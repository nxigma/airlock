use domain::{DeliveryOutcome, EventId, EventStatus, Provider, WebhookEvent};
use storage::{DeliveryLog, EventCursor, EventFilter, Storage};

async fn add(storage: &Storage, provider: &str, body: &str, received_at_ms: i64) -> EventId {
    let event = WebhookEvent::with_default_deadline(
        Provider::new(provider).unwrap(),
        None,
        body.as_bytes().to_vec(),
        received_at_ms,
    );
    storage.insert_event(&event).await.unwrap();
    event.id
}

async fn attempt(
    storage: &Storage,
    id: &EventId,
    n: u32,
    status: Option<u16>,
    error: Option<&str>,
) {
    storage
        .record_delivery(&DeliveryLog {
            event_id: id.clone(),
            attempt: n,
            started_at_ms: 1_000 * i64::from(n),
            finished_at_ms: 1_000 * i64::from(n) + 25,
            outcome: DeliveryOutcome::Retry,
            status_code: status,
            error: error.map(str::to_owned),
        })
        .await
        .unwrap();
}

fn filter(limit: u32) -> EventFilter {
    EventFilter {
        limit,
        ..EventFilter::default()
    }
}

#[tokio::test]
async fn pages_newest_first_without_gaps_or_repeats() {
    let storage = Storage::open_in_memory().await.unwrap();
    // Two events share a timestamp, so the cursor must break ties by id.
    let mut ids = Vec::new();
    for (i, at) in [10, 20, 20, 30, 40].into_iter().enumerate() {
        ids.push(add(&storage, "mengantar", &format!("b{i}"), at).await);
    }

    let mut seen = Vec::new();
    let mut page_filter = filter(2);
    loop {
        let page = storage.list_events(&page_filter).await.unwrap();
        seen.extend(page.events.iter().map(|e| (e.received_at_ms, e.id.clone())));
        match page.next {
            Some(next) => page_filter.after = Some(next),
            None => break,
        }
    }

    assert_eq!(seen.len(), 5);
    let times: Vec<_> = seen.iter().map(|(at, _)| *at).collect();
    assert_eq!(times, [40, 30, 20, 20, 10]);
    let mut unique: Vec<_> = seen.iter().map(|(_, id)| id.as_str().to_owned()).collect();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 5);
}

#[tokio::test]
async fn filters_by_status_provider_and_time() {
    let storage = Storage::open_in_memory().await.unwrap();
    let a = add(&storage, "mengantar", "a", 100).await;
    let b = add(&storage, "shopee", "b", 200).await;
    add(&storage, "mengantar", "c", 300).await;
    storage.mark_dead(&a, 1, 150).await.unwrap();
    storage.mark_dead(&b, 1, 250).await.unwrap();

    let dead = storage
        .list_events(&EventFilter {
            status: Some(EventStatus::Dead),
            ..filter(50)
        })
        .await
        .unwrap();
    assert_eq!(dead.events.len(), 2);

    let dead_mengantar = storage
        .list_events(&EventFilter {
            status: Some(EventStatus::Dead),
            provider: Some("mengantar".into()),
            ..filter(50)
        })
        .await
        .unwrap();
    assert_eq!(dead_mengantar.events.len(), 1);
    assert_eq!(dead_mengantar.events[0].id, a);

    let window = storage
        .list_events(&EventFilter {
            received_from_ms: Some(200),
            received_to_ms: Some(300),
            ..filter(50)
        })
        .await
        .unwrap();
    assert_eq!(window.events.len(), 1);
    assert_eq!(window.events[0].id, b);
}

#[tokio::test]
async fn summary_carries_the_latest_attempt() {
    let storage = Storage::open_in_memory().await.unwrap();
    let id = add(&storage, "mengantar", "body", 100).await;
    attempt(&storage, &id, 1, None, Some("connection refused")).await;
    attempt(&storage, &id, 2, Some(503), None).await;

    let page = storage.list_events(&filter(10)).await.unwrap();
    let summary = &page.events[0];
    assert_eq!(summary.last_status_code, Some(503));
    assert_eq!(summary.last_error, None);
    assert_eq!(summary.body_bytes, 4);

    let attempts = storage.delivery_attempts(&id).await.unwrap();
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0].error.as_deref(), Some("connection refused"));
    assert_eq!(attempts[1].status_code, Some(503));
    assert_eq!(attempts[1].latency_ms, 25);
}

#[tokio::test]
async fn limit_is_clamped() {
    let storage = Storage::open_in_memory().await.unwrap();
    add(&storage, "mengantar", "one", 1).await;
    add(&storage, "mengantar", "two", 2).await;
    let page = storage.list_events(&filter(0)).await.unwrap();
    assert_eq!(page.events.len(), 1);
    assert!(page.next.is_some());
}

#[tokio::test]
async fn counts_by_provider_and_status() {
    let storage = Storage::open_in_memory().await.unwrap();
    let a = add(&storage, "mengantar", "a", 1).await;
    add(&storage, "mengantar", "b", 2).await;
    add(&storage, "shopee", "c", 3).await;
    storage.mark_delivered(&a, 1, 5).await.unwrap();

    let counts: Vec<_> = storage
        .status_counts()
        .await
        .unwrap()
        .into_iter()
        .map(|c| (c.provider, c.status, c.count))
        .collect();
    assert_eq!(
        counts,
        [
            ("mengantar".into(), EventStatus::Delivered, 1),
            ("mengantar".into(), EventStatus::Pending, 1),
            ("shopee".into(), EventStatus::Pending, 1),
        ]
    );
}

#[tokio::test]
async fn replays_dead_events_per_provider_with_audits() {
    let storage = Storage::open_in_memory().await.unwrap();
    let m1 = add(&storage, "mengantar", "m1", 1).await;
    let m2 = add(&storage, "mengantar", "m2", 2).await;
    let s1 = add(&storage, "shopee", "s1", 3).await;
    for id in [&m1, &m2, &s1] {
        storage.mark_dead(id, 3, 10).await.unwrap();
    }

    assert!(storage.replay_dead(None, "  ", 20).await.is_err());

    let requeued = storage
        .replay_dead(Some("mengantar"), "rifki", 20)
        .await
        .unwrap();
    assert_eq!(requeued, 2);
    for id in [&m1, &m2] {
        let event = storage.get_event(id).await.unwrap().unwrap();
        assert_eq!(event.status, EventStatus::Pending);
        assert_eq!(event.attempts, 0);
        let audits = storage.replay_audits(id).await.unwrap();
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].actor, "rifki");
    }
    let shopee = storage.get_event(&s1).await.unwrap().unwrap();
    assert_eq!(shopee.status, EventStatus::Dead);
    assert!(storage.replay_audits(&s1).await.unwrap().is_empty());

    assert_eq!(storage.replay_dead(None, "rifki", 30).await.unwrap(), 1);
}

#[test]
fn cursor_round_trips_and_rejects_garbage() {
    let cursor = EventCursor {
        received_at_ms: 1_796_000_000_000,
        id: "c0229176-2edb-460c-959b-28595ffa6a70".into(),
    };
    assert_eq!(EventCursor::decode(&cursor.encode()), Some(cursor));
    for bad in ["", "abc", "12", "12.", "x.id"] {
        assert_eq!(EventCursor::decode(bad), None, "{bad}");
    }
}

#[tokio::test]
async fn status_listing_uses_an_index() {
    let storage = Storage::open_in_memory().await.unwrap();
    let plan: Vec<(i64, i64, i64, String)> = sqlx::query_as(
        "EXPLAIN QUERY PLAN SELECT id FROM webhook_events
         WHERE status = ? ORDER BY received_at_ms DESC, id DESC LIMIT 51",
    )
    .bind("DEAD")
    .fetch_all(storage.pool())
    .await
    .unwrap();
    let detail: Vec<_> = plan.into_iter().map(|row| row.3).collect();
    assert!(
        detail
            .iter()
            .any(|step| step.contains("idx_webhook_events_status_received")),
        "{detail:?}"
    );
    assert!(
        !detail.iter().any(|step| step.contains("TEMP B-TREE")),
        "sorts in memory: {detail:?}"
    );
}
