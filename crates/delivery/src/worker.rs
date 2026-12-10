//! The delivery loop: claim due events, sign, send, and apply retry rules.

use std::sync::Arc;
use std::time::Duration;

use domain::{
    DeliveryOutcome, RetryPolicy, RetrySchedule, WebhookEvent, classify_failure, classify_status,
};
use signing::WebhookSigner;
use storage::{DeliveryLog, Storage};
use tokio_util::sync::CancellationToken;

use crate::DeliveryError;
use crate::sender::{Envelope, EnvelopeSender};

type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;
type Jitter = Arc<dyn Fn() -> f64 + Send + Sync>;

/// Outcome counters for a single [`DeliveryWorker::tick`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TickReport {
    /// Events claimed from the queue.
    pub claimed: usize,
    /// Events the receiver accepted.
    pub delivered: usize,
    /// Events rescheduled for another attempt.
    pub retried: usize,
    /// Events moved to the DLQ.
    pub dead: usize,
    /// Events whose status could not be updated (logged, not fatal).
    pub errors: usize,
}

enum AttemptResult {
    Delivered,
    Retried,
    Dead,
}

/// Delivers stored events to the downstream receiver on a fixed polling
/// interval.
///
/// SQLite is the queue: each `tick` atomically claims due rows with
/// [`Storage::claim_due`], delivers them, and records the resulting status. The
/// worker holds no external state: on start, [`DeliveryWorker::run`] requeues
/// every `DELIVERING` row left by a crash or restart, and while running it
/// periodically sweeps rows stuck in `DELIVERING` (e.g. after a failed status
/// update).
///
/// Exactly one worker may run against a database; the startup requeue assumes
/// no other worker has deliveries in flight.
pub struct DeliveryWorker {
    storage: Storage,
    signer: WebhookSigner,
    sender: Arc<dyn EnvelopeSender>,
    policy: RetryPolicy,
    batch_size: u32,
    poll_interval: Duration,
    stale_after_ms: i64,
    sweep_interval_ms: i64,
    clock: Clock,
    jitter: Jitter,
}

impl std::fmt::Debug for DeliveryWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeliveryWorker")
            .field("signer", &self.signer)
            .field("policy", &self.policy)
            .field("batch_size", &self.batch_size)
            .field("poll_interval", &self.poll_interval)
            .field("stale_after_ms", &self.stale_after_ms)
            .finish_non_exhaustive()
    }
}

impl DeliveryWorker {
    /// Build a worker with production defaults: 32 events per tick, 500 ms
    /// polling, and a 5 minute stale-delivery window.
    #[must_use]
    pub fn new(storage: Storage, signer: WebhookSigner, sender: Arc<dyn EnvelopeSender>) -> Self {
        Self {
            storage,
            signer,
            sender,
            policy: RetryPolicy::default(),
            batch_size: 32,
            poll_interval: Duration::from_millis(500),
            stale_after_ms: 5 * 60 * 1000,
            sweep_interval_ms: 60 * 1000,
            clock: Arc::new(unix_now_ms),
            jitter: Arc::new(random_jitter),
        }
    }

    /// Override the exponential backoff policy.
    #[must_use]
    pub fn with_retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Override how many events are claimed per tick.
    #[must_use]
    pub fn with_batch_size(mut self, batch_size: u32) -> Self {
        self.batch_size = batch_size;
        self
    }

    /// Override how long the worker sleeps between ticks.
    #[must_use]
    pub fn with_poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = poll_interval;
        self
    }

    /// Override how long a `DELIVERING` row may be stale before it is requeued.
    #[must_use]
    pub fn with_stale_after_ms(mut self, stale_after_ms: i64) -> Self {
        self.stale_after_ms = stale_after_ms;
        self
    }

    /// Override how often running workers sweep stale `DELIVERING` rows.
    #[must_use]
    pub fn with_sweep_interval_ms(mut self, sweep_interval_ms: i64) -> Self {
        self.sweep_interval_ms = sweep_interval_ms;
        self
    }

    /// Inject the clock used for signing timestamps and status updates.
    ///
    /// Mostly useful in tests; production uses [`SystemTime`].
    #[must_use]
    pub fn with_clock(mut self, clock: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// Inject the jitter source. The value is clamped to `[0, 1]` by
    /// [`RetryPolicy::delay_ms`].
    #[must_use]
    pub fn with_jitter(mut self, jitter: impl Fn() -> f64 + Send + Sync + 'static) -> Self {
        self.jitter = Arc::new(jitter);
        self
    }

    /// Claim and deliver up to one batch of due events as of `now_ms`.
    ///
    /// Per-event storage errors are logged and counted in
    /// [`TickReport::errors`]; they do not abort the batch.
    pub async fn tick(&self, now_ms: i64) -> Result<TickReport, DeliveryError> {
        let events = self.storage.claim_due(now_ms, self.batch_size).await?;
        let mut report = TickReport {
            claimed: events.len(),
            ..TickReport::default()
        };

        for event in &events {
            match self.deliver_one(event).await {
                Ok(AttemptResult::Delivered) => report.delivered += 1,
                Ok(AttemptResult::Retried) => report.retried += 1,
                Ok(AttemptResult::Dead) => report.dead += 1,
                Err(error) => {
                    report.errors += 1;
                    tracing::error!(
                        event_id = event.id.as_str(),
                        error = %error,
                        "failed to update event after delivery attempt"
                    );
                }
            }
        }

        Ok(report)
    }

    /// Run until `stopping` is cancelled.
    ///
    /// Every `DELIVERING` row is requeued at startup, whatever its age: a
    /// restart can follow a crash within seconds, and nothing is in flight yet.
    /// Tick and sweep errors are logged rather than fatal so a transient
    /// database hiccup does not take the host down.
    pub async fn run(&self, stopping: CancellationToken) -> Result<(), DeliveryError> {
        let requeued = self.storage.requeue_all_delivering((self.clock)()).await?;
        if requeued > 0 {
            tracing::warn!(
                requeued,
                "requeued DELIVERING events left by a previous run"
            );
        }

        let mut last_sweep_ms = (self.clock)();
        loop {
            let now_ms = (self.clock)();
            if now_ms.saturating_sub(last_sweep_ms) >= self.sweep_interval_ms {
                last_sweep_ms = now_ms;
                match self
                    .storage
                    .requeue_stale_delivering(now_ms, self.stale_after_ms)
                    .await
                {
                    Ok(0) => {}
                    Ok(requeued) => {
                        tracing::warn!(requeued, "requeued stuck DELIVERING events");
                    }
                    Err(error) => tracing::error!(error = %error, "stale delivery sweep failed"),
                }
            }

            match self.tick((self.clock)()).await {
                Ok(report) if report.claimed > 0 => tracing::debug!(
                    claimed = report.claimed,
                    delivered = report.delivered,
                    retried = report.retried,
                    dead = report.dead,
                    errors = report.errors,
                    "delivery tick"
                ),
                Ok(_) => {}
                Err(error) => tracing::error!(error = %error, "delivery tick failed"),
            }

            tokio::select! {
                () = stopping.cancelled() => return Ok(()),
                () = tokio::time::sleep(self.poll_interval) => {}
            }
        }
    }

    async fn deliver_one(&self, event: &WebhookEvent) -> Result<AttemptResult, DeliveryError> {
        let started_at_ms = (self.clock)();
        let timestamp = started_at_ms / 1_000;
        let signature = self
            .signer
            .signature(event.id.as_str(), timestamp, &event.raw_body);
        let envelope = Envelope {
            id: event.id.as_str(),
            timestamp,
            signature: &signature,
            body: &event.raw_body,
        };

        let (outcome, status_code, error) = match self.sender.send(&envelope).await {
            Ok(status) => (classify_status(status), Some(status), None),
            Err(failure) => (
                classify_failure(failure.as_failure()),
                None,
                Some(failure.to_string()),
            ),
        };

        let attempt = event.attempts.saturating_add(1);
        let finished_at_ms = (self.clock)();

        self.storage
            .record_delivery(&DeliveryLog {
                event_id: event.id.clone(),
                attempt,
                started_at_ms,
                finished_at_ms,
                outcome,
                status_code,
                error,
            })
            .await?;

        match outcome {
            DeliveryOutcome::Delivered => {
                self.storage
                    .mark_delivered(&event.id, attempt, finished_at_ms)
                    .await?;
                Ok(AttemptResult::Delivered)
            }
            DeliveryOutcome::Dead => {
                self.storage
                    .mark_dead(&event.id, attempt, finished_at_ms)
                    .await?;
                Ok(AttemptResult::Dead)
            }
            DeliveryOutcome::Retry => {
                let jitter = (self.jitter)();
                match self
                    .policy
                    .schedule(finished_at_ms, attempt, event.deliver_by_ms, jitter)
                {
                    RetrySchedule::RetryAt(next_retry_at_ms) => {
                        self.storage
                            .schedule_retry(&event.id, attempt, next_retry_at_ms, finished_at_ms)
                            .await?;
                        Ok(AttemptResult::Retried)
                    }
                    RetrySchedule::Exhausted => {
                        self.storage
                            .mark_dead(&event.id, attempt, finished_at_ms)
                            .await?;
                        Ok(AttemptResult::Dead)
                    }
                }
            }
        }
    }
}

fn unix_now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

fn random_jitter() -> f64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.subsec_nanos())
        .unwrap_or(0);
    f64::from(nanos) / 1_000_000_000.0
}
