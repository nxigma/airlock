use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use delivery::{
    AttemptRecord, DeliveryObserver, DeliveryTargets, DeliveryWorker, Envelope, EnvelopeSender,
    SendFuture, SendResponse, TransportError,
};
use domain::{DeliveryOutcome, EventStatus, Provider, WebhookEvent};
use signing::{WebhookSigner, WebhookVerifier};
use storage::Storage;
use tokio_util::sync::CancellationToken;

const SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
const T0: i64 = 1_700_000_000_000;

const ERP_URL: &str = "http://erp.test/webhooks/relay";

#[derive(Clone)]
struct Sent {
    url: String,
    id: String,
    timestamp: i64,
    signature: String,
    body: Vec<u8>,
    traceparent: Option<String>,
    original_headers: Vec<(String, String)>,
}

struct FakeSender {
    responses: Mutex<VecDeque<Result<SendResponse, TransportError>>>,
    sent: Mutex<Vec<Sent>>,
}

impl FakeSender {
    fn new(responses: impl IntoIterator<Item = Result<u16, TransportError>>) -> Arc<Self> {
        Self::with_responses(
            responses
                .into_iter()
                .map(|response| response.map(SendResponse::from)),
        )
    }

    fn with_responses(
        responses: impl IntoIterator<Item = Result<SendResponse, TransportError>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(responses.into_iter().collect()),
            sent: Mutex::new(Vec::new()),
        })
    }

    fn sent(&self) -> Vec<Sent> {
        self.sent.lock().unwrap().clone()
    }
}

impl EnvelopeSender for FakeSender {
    fn send<'a>(&'a self, envelope: &'a Envelope<'_>) -> SendFuture<'a> {
        Box::pin(async move {
            self.sent.lock().unwrap().push(Sent {
                url: envelope.url.to_owned(),
                id: envelope.id.to_owned(),
                timestamp: envelope.timestamp,
                signature: envelope.signature.to_owned(),
                body: envelope.body.to_vec(),
                traceparent: envelope.traceparent.map(str::to_owned),
                original_headers: envelope.original_headers.to_vec(),
            });
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(SendResponse::from(200)))
        })
    }
}

fn build_worker(storage: &Storage, sender: Arc<FakeSender>, now: Arc<AtomicI64>) -> DeliveryWorker {
    build_worker_with(
        storage,
        sender,
        now,
        DeliveryTargets::new(Some(ERP_URL.to_owned())).unwrap(),
    )
}

fn build_worker_with(
    storage: &Storage,
    sender: Arc<FakeSender>,
    now: Arc<AtomicI64>,
    targets: DeliveryTargets,
) -> DeliveryWorker {
    let signer = WebhookSigner::from_secret(SECRET).unwrap();
    DeliveryWorker::new(
        storage.clone(),
        signer,
        sender as Arc<dyn EnvelopeSender>,
        targets,
    )
    .with_batch_size(10)
    .with_poll_interval(Duration::from_millis(10))
    .with_clock(move || now.load(Ordering::SeqCst))
    .with_jitter(|| 0.0)
}

async fn seed(storage: &Storage, provider_event_id: &str, now_ms: i64) -> WebhookEvent {
    let event = WebhookEvent::with_default_deadline(
        Provider::new("mengantar").unwrap(),
        Some(provider_event_id.to_owned()),
        br#"{"order_id":"ORD-1"}"#.to_vec(),
        now_ms,
    );
    storage.insert_event(&event).await.unwrap();
    event
}

#[tokio::test]
async fn delivers_and_signs_a_valid_envelope() {
    let storage = Storage::open_in_memory().await.unwrap();
    let now = Arc::new(AtomicI64::new(T0));
    let event = seed(&storage, "ORD-1", T0).await;
    let sender = FakeSender::new([Ok(200)]);
    let worker = build_worker(&storage, sender.clone(), now.clone());

    let report = worker.tick(T0).await.unwrap();
    assert_eq!(report.claimed, 1);
    assert_eq!(report.delivered, 1);

    let stored = storage.get_event(&event.id).await.unwrap().unwrap();
    assert_eq!(stored.status, EventStatus::Delivered);
    assert_eq!(stored.attempts, 1);

    let sent = sender.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].id, event.id.as_str());
    assert_eq!(sent[0].timestamp, T0 / 1_000);
    assert_eq!(sent[0].body, event.raw_body);

    let verifier = WebhookVerifier::from_secrets([SECRET]).unwrap();
    verifier
        .verify_at(
            &sent[0].id,
            &sent[0].timestamp.to_string(),
            &sent[0].signature,
            &sent[0].body,
            sent[0].timestamp,
        )
        .unwrap();

    let (outcome, status): (String, Option<i64>) =
        sqlx::query_as("SELECT outcome, status_code FROM delivery_logs WHERE event_id = ?")
            .bind(event.id.as_str())
            .fetch_one(storage.pool())
            .await
            .unwrap();
    assert_eq!(outcome, "delivered");
    assert_eq!(status, Some(200));
}

#[tokio::test]
async fn retries_server_error_then_delivers() {
    let storage = Storage::open_in_memory().await.unwrap();
    let now = Arc::new(AtomicI64::new(T0));
    let event = seed(&storage, "ORD-1", T0).await;
    let sender = FakeSender::new([Ok(500), Ok(200)]);
    let worker = build_worker(&storage, sender.clone(), now.clone());

    let report = worker.tick(T0).await.unwrap();
    assert_eq!(report.retried, 1);

    let retrying = storage.get_event(&event.id).await.unwrap().unwrap();
    assert_eq!(retrying.status, EventStatus::Retrying);
    assert_eq!(retrying.attempts, 1);
    let next = retrying.next_retry_at_ms.expect("retry is scheduled");
    assert_eq!(next, T0 + 500);

    now.store(next, Ordering::SeqCst);
    let report = worker.tick(next).await.unwrap();
    assert_eq!(report.delivered, 1);

    let delivered = storage.get_event(&event.id).await.unwrap().unwrap();
    assert_eq!(delivered.status, EventStatus::Delivered);
    assert_eq!(delivered.attempts, 2);
    assert_eq!(sender.sent().len(), 2);
}

#[tokio::test]
async fn permanent_failure_goes_dead() {
    let storage = Storage::open_in_memory().await.unwrap();
    let now = Arc::new(AtomicI64::new(T0));
    let event = seed(&storage, "ORD-1", T0).await;
    let sender = FakeSender::new([Ok(400)]);
    let worker = build_worker(&storage, sender.clone(), now.clone());

    let report = worker.tick(T0).await.unwrap();
    assert_eq!(report.dead, 1);

    let stored = storage.get_event(&event.id).await.unwrap().unwrap();
    assert_eq!(stored.status, EventStatus::Dead);
    assert_eq!(stored.attempts, 1);
}

#[tokio::test]
async fn transport_timeout_is_retried_and_logged() {
    let storage = Storage::open_in_memory().await.unwrap();
    let now = Arc::new(AtomicI64::new(T0));
    let event = seed(&storage, "ORD-1", T0).await;
    let sender = FakeSender::new([Err(TransportError::Timeout)]);
    let worker = build_worker(&storage, sender.clone(), now.clone());

    let report = worker.tick(T0).await.unwrap();
    assert_eq!(report.retried, 1);

    let stored = storage.get_event(&event.id).await.unwrap().unwrap();
    assert_eq!(stored.status, EventStatus::Retrying);

    let (outcome, status, error): (String, Option<i64>, Option<String>) =
        sqlx::query_as("SELECT outcome, status_code, error FROM delivery_logs WHERE event_id = ?")
            .bind(event.id.as_str())
            .fetch_one(storage.pool())
            .await
            .unwrap();
    assert_eq!(outcome, "retry");
    assert_eq!(status, None);
    assert_eq!(error.as_deref(), Some("request timed out"));
}

#[tokio::test]
async fn exhausted_budget_goes_dead() {
    let storage = Storage::open_in_memory().await.unwrap();
    let now = Arc::new(AtomicI64::new(T0));
    let event = WebhookEvent::new(
        Provider::new("mengantar").unwrap(),
        Some("ORD-1".to_owned()),
        br#"{"order_id":"ORD-1"}"#.to_vec(),
        T0,
        100,
    );
    storage.insert_event(&event).await.unwrap();
    let sender = FakeSender::new([Ok(500)]);
    let worker = build_worker(&storage, sender.clone(), now.clone());

    let report = worker.tick(T0).await.unwrap();
    assert_eq!(report.dead, 1);

    let stored = storage.get_event(&event.id).await.unwrap().unwrap();
    assert_eq!(stored.status, EventStatus::Dead);
    assert_eq!(stored.attempts, 1);
}

#[tokio::test]
async fn claims_at_most_batch_size_per_tick() {
    let storage = Storage::open_in_memory().await.unwrap();
    let now = Arc::new(AtomicI64::new(T0));
    for id in ["ORD-1", "ORD-2", "ORD-3"] {
        seed(&storage, id, T0).await;
    }
    let sender = FakeSender::new([Ok(200), Ok(200), Ok(200)]);
    let worker = build_worker(&storage, sender.clone(), now.clone()).with_batch_size(2);

    let first = worker.tick(T0).await.unwrap();
    assert_eq!(first.claimed, 2);
    assert_eq!(first.delivered, 2);

    let second = worker.tick(T0).await.unwrap();
    assert_eq!(second.claimed, 1);
    assert_eq!(second.delivered, 1);
}

#[tokio::test]
async fn run_stops_when_cancelled() {
    let storage = Storage::open_in_memory().await.unwrap();
    let now = Arc::new(AtomicI64::new(T0));
    let sender = FakeSender::new([Ok(200)]);
    let worker = Arc::new(build_worker(&storage, sender, now));

    let token = CancellationToken::new();
    let runner = {
        let worker = worker.clone();
        let token = token.clone();
        tokio::spawn(async move { worker.run(token).await })
    };

    tokio::time::sleep(Duration::from_millis(50)).await;
    token.cancel();

    let joined = tokio::time::timeout(Duration::from_secs(2), runner)
        .await
        .expect("worker did not stop after cancellation")
        .expect("worker task panicked");
    joined.unwrap();
}

#[tokio::test]
async fn run_requeues_recent_delivering_events_on_start() {
    let storage = Storage::open_in_memory().await.unwrap();
    let now = Arc::new(AtomicI64::new(T0));
    let event = seed(&storage, "evt-crash", T0).await;
    // A previous run claimed it a moment before crashing.
    storage.claim_due(T0, 10).await.unwrap();

    let sender = FakeSender::new([Ok(200)]);
    let worker = Arc::new(build_worker(&storage, sender.clone(), now.clone()));
    let token = CancellationToken::new();
    let runner = {
        let worker = worker.clone();
        let token = token.clone();
        tokio::spawn(async move { worker.run(token).await })
    };

    tokio::time::sleep(Duration::from_millis(100)).await;
    token.cancel();
    runner.await.unwrap().unwrap();

    assert_eq!(sender.sent().len(), 1);
    assert_eq!(
        storage.get_event(&event.id).await.unwrap().unwrap().status,
        EventStatus::Delivered
    );
}

#[tokio::test]
async fn run_sweeps_events_stuck_in_delivering() {
    let storage = Storage::open_in_memory().await.unwrap();
    let now = Arc::new(AtomicI64::new(T0));
    let sender = FakeSender::new([]);
    let worker = Arc::new(
        build_worker(&storage, sender.clone(), now.clone())
            .with_stale_after_ms(1_000)
            .with_sweep_interval_ms(0),
    );
    let token = CancellationToken::new();
    let runner = {
        let worker = worker.clone();
        let token = token.clone();
        tokio::spawn(async move { worker.run(token).await })
    };
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Claimed while the worker runs, then left behind (e.g. a failed update).
    let event = seed(&storage, "evt-stuck", T0).await;
    sqlx::query("UPDATE webhook_events SET status = 'DELIVERING' WHERE id = ?")
        .bind(event.id.as_str())
        .execute(storage.pool())
        .await
        .unwrap();
    now.store(T0 + 2_000, Ordering::SeqCst);

    tokio::time::sleep(Duration::from_millis(100)).await;
    token.cancel();
    runner.await.unwrap().unwrap();

    assert_eq!(
        storage.get_event(&event.id).await.unwrap().unwrap().status,
        EventStatus::Delivered
    );
}

type Attempt = (u32, DeliveryOutcome, bool, Option<u16>);

#[derive(Clone, Default)]
struct RecordingObserver(Arc<Mutex<Vec<Attempt>>>);

impl DeliveryObserver for RecordingObserver {
    fn on_attempt(&self, record: &AttemptRecord<'_>) {
        self.0.lock().unwrap().push((
            record.attempt,
            record.outcome,
            record.exhausted,
            record.status_code,
        ));
    }
}

#[tokio::test]
async fn honors_retry_after_from_the_receiver() {
    let storage = Storage::open_in_memory().await.unwrap();
    let now = Arc::new(AtomicI64::new(T0));
    let event = seed(&storage, "evt-429", T0).await;
    let sender = FakeSender::with_responses([Ok(SendResponse {
        status: 429,
        retry_after_ms: Some(120_000),
    })]);
    let worker = build_worker(&storage, sender, now);

    worker.tick(T0).await.unwrap();

    let stored = storage.get_event(&event.id).await.unwrap().unwrap();
    assert_eq!(stored.status, EventStatus::Retrying);
    // Backoff alone would be ~0.5-1s; Retry-After pushes it to 120s.
    assert_eq!(stored.next_retry_at_ms, Some(T0 + 120_000));
}

#[tokio::test]
async fn forwards_trace_and_original_headers() {
    let storage = Storage::open_in_memory().await.unwrap();
    let now = Arc::new(AtomicI64::new(T0));
    let headers = vec![("x-signature".to_owned(), "abc".to_owned())];
    let event = WebhookEvent::with_default_deadline(
        Provider::new("mengantar").unwrap(),
        Some("evt-trace".to_owned()),
        b"{}".to_vec(),
        T0,
    )
    .with_traceparent("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
    .with_original_headers(headers.clone());
    storage.insert_event(&event).await.unwrap();
    let sender = FakeSender::new([Ok(200)]);
    let worker = build_worker(&storage, sender.clone(), now);

    worker.tick(T0).await.unwrap();

    let sent = &sender.sent()[0];
    assert_eq!(sent.original_headers, headers);
    let traceparent = sent.traceparent.as_deref().unwrap();
    assert!(traceparent.starts_with("00-0af7651916cd43dd8448eb211c80319c-"));
    assert!(!traceparent.contains("b7ad6b7169203331"));
}

#[tokio::test]
async fn reports_every_attempt_to_the_observer() {
    let storage = Storage::open_in_memory().await.unwrap();
    let now = Arc::new(AtomicI64::new(T0));
    seed(&storage, "evt-obs", T0).await;
    let observer = RecordingObserver::default();
    let sender = FakeSender::new([Ok(503), Ok(200)]);
    let worker = build_worker(&storage, sender, now).with_observer(observer.clone());

    worker.tick(T0).await.unwrap();
    worker.tick(T0 + 60_000).await.unwrap();

    assert_eq!(
        *observer.0.lock().unwrap(),
        vec![
            (1, DeliveryOutcome::Retry, false, Some(503)),
            (2, DeliveryOutcome::Delivered, false, Some(200)),
        ]
    );
}

fn event_for(provider: &str, id: &str) -> WebhookEvent {
    WebhookEvent::with_default_deadline(
        Provider::new(provider).unwrap(),
        Some(id.to_owned()),
        format!("{{\"id\":\"{id}\"}}").into_bytes(),
        T0,
    )
}

#[tokio::test]
async fn delivers_each_provider_to_its_own_url() {
    let storage = Storage::open_in_memory().await.unwrap();
    let now = Arc::new(AtomicI64::new(T0));
    storage
        .insert_event(&event_for("mengantar", "m-1"))
        .await
        .unwrap();
    storage
        .insert_event(&event_for("shopee", "s-1"))
        .await
        .unwrap();
    let sender = FakeSender::new([Ok(200), Ok(200)]);
    let targets = DeliveryTargets::new(Some("http://erp/default".to_owned()))
        .unwrap()
        .with_provider("shopee", "http://erp/marketplace/shopee")
        .unwrap();
    let worker = build_worker_with(&storage, sender.clone(), now, targets);

    worker.tick(T0).await.unwrap();

    let mut urls: Vec<_> = sender
        .sent()
        .into_iter()
        .map(|sent| (String::from_utf8(sent.body).unwrap(), sent.url))
        .collect();
    urls.sort();
    assert_eq!(
        urls,
        vec![
            (
                r#"{"id":"m-1"}"#.to_owned(),
                "http://erp/default".to_owned()
            ),
            (
                r#"{"id":"s-1"}"#.to_owned(),
                "http://erp/marketplace/shopee".to_owned()
            ),
        ]
    );
}

#[tokio::test]
async fn events_without_a_target_go_to_the_dlq() {
    let storage = Storage::open_in_memory().await.unwrap();
    let now = Arc::new(AtomicI64::new(T0));
    let orphan = event_for("removed", "r-1");
    storage.insert_event(&orphan).await.unwrap();
    let sender = FakeSender::new([]);
    let targets = DeliveryTargets::new(None)
        .unwrap()
        .with_provider("mengantar", "http://erp/shipping/mengantar")
        .unwrap();
    let worker = build_worker_with(&storage, sender.clone(), now, targets);

    let report = worker.tick(T0).await.unwrap();

    assert_eq!(report.dead, 1);
    assert!(sender.sent().is_empty());
    assert_eq!(
        storage.get_event(&orphan.id).await.unwrap().unwrap().status,
        EventStatus::Dead
    );
    let error: Option<String> =
        sqlx::query_scalar("SELECT error FROM delivery_logs WHERE event_id = ?")
            .bind(orphan.id.as_str())
            .fetch_one(storage.pool())
            .await
            .unwrap();
    assert!(error.unwrap().contains("no delivery URL"));
}

/// Answers only once `size` sends are in flight at the same time.
struct BarrierSender {
    barrier: tokio::sync::Barrier,
}

impl EnvelopeSender for BarrierSender {
    fn send<'a>(&'a self, _envelope: &'a Envelope<'_>) -> SendFuture<'a> {
        Box::pin(async move {
            self.barrier.wait().await;
            Ok(SendResponse::from(200))
        })
    }
}

#[tokio::test]
async fn delivers_a_batch_concurrently() {
    let storage = Storage::open_in_memory().await.unwrap();
    for n in 0..5 {
        seed(&storage, &format!("ORD-{n}"), T0).await;
    }
    let sender = Arc::new(BarrierSender {
        barrier: tokio::sync::Barrier::new(5),
    });
    let worker = DeliveryWorker::new(
        storage.clone(),
        WebhookSigner::from_secret(SECRET).unwrap(),
        sender as Arc<dyn EnvelopeSender>,
        DeliveryTargets::new(Some(ERP_URL.to_owned())).unwrap(),
    )
    .with_batch_size(10)
    .with_clock(|| T0);

    // Sequential delivery would wait at the barrier forever.
    let report = tokio::time::timeout(Duration::from_secs(5), worker.tick(T0))
        .await
        .expect("the batch was not delivered concurrently")
        .unwrap();
    assert_eq!(report.delivered, 5);
}

#[tokio::test]
async fn drains_a_backlog_without_waiting_between_full_batches() {
    let storage = Storage::open_in_memory().await.unwrap();
    for n in 0..50 {
        seed(&storage, &format!("ORD-{n}"), T0).await;
    }
    let sender = FakeSender::new([]);
    let worker = Arc::new(
        DeliveryWorker::new(
            storage.clone(),
            WebhookSigner::from_secret(SECRET).unwrap(),
            sender.clone() as Arc<dyn EnvelopeSender>,
            DeliveryTargets::new(Some(ERP_URL.to_owned())).unwrap(),
        )
        .with_batch_size(10)
        .with_poll_interval(Duration::from_secs(60))
        .with_clock(|| T0),
    );

    // Five full batches with a 60s poll interval: only possible if a full
    // batch is followed by the next claim at once.
    let stopping = CancellationToken::new();
    let run = tokio::spawn({
        let worker = Arc::clone(&worker);
        let stopping = stopping.clone();
        async move { worker.run(stopping).await }
    });
    let drained = tokio::time::timeout(Duration::from_secs(5), async {
        while sender.sent().len() < 50 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    stopping.cancel();
    run.await.unwrap().unwrap();
    assert!(
        drained.is_ok(),
        "only {} of 50 delivered",
        sender.sent().len()
    );
}
