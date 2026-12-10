use domain::{DEFAULT_MAX_TOTAL_MS, DeliveryOutcome, EventStatus, Provider, WebhookEvent};
use storage::{DeliveryLog, InsertOutcome, QueueStats, Storage};

fn event(provider_event_id: Option<&str>, body: &[u8], now_ms: i64) -> WebhookEvent {
    WebhookEvent::with_default_deadline(
        Provider::new("mengantar").unwrap(),
        provider_event_id.map(str::to_owned),
        body.to_vec(),
        now_ms,
    )
}

async fn count_events(storage: &Storage) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM webhook_events")
        .fetch_one(storage.pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn applies_wal_and_full_pragmas() {
    let dir = tempfile::tempdir().unwrap();
    let storage = Storage::open(dir.path().join("airlock.db")).await.unwrap();

    let journal: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(storage.pool())
        .await
        .unwrap();
    let synchronous: i64 = sqlx::query_scalar("PRAGMA synchronous")
        .fetch_one(storage.pool())
        .await
        .unwrap();
    let busy_timeout: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
        .fetch_one(storage.pool())
        .await
        .unwrap();

    assert_eq!(journal.to_ascii_lowercase(), "wal");
    assert_eq!(synchronous, 2); // FULL
    assert_eq!(busy_timeout, 5000);
}

#[tokio::test]
async fn inserts_and_detects_duplicate_by_event_id() {
    let storage = Storage::open_in_memory().await.unwrap();

    let first = event(Some("ORD-1"), b"first", 1_000);
    assert_eq!(
        storage.insert_event(&first).await.unwrap(),
        InsertOutcome::Inserted {
            id: first.id.clone()
        }
    );

    let duplicate = event(Some("ORD-1"), b"different body", 2_000);
    assert_eq!(
        storage.insert_event(&duplicate).await.unwrap(),
        InsertOutcome::Duplicate {
            existing_id: first.id.clone()
        }
    );
    assert_eq!(count_events(&storage).await, 1);
}

#[tokio::test]
async fn dedups_by_body_hash_when_event_id_is_absent() {
    let storage = Storage::open_in_memory().await.unwrap();

    let first = event(None, b"same", 1_000);
    storage.insert_event(&first).await.unwrap();

    let same_body = event(None, b"same", 2_000);
    assert_eq!(
        storage.insert_event(&same_body).await.unwrap(),
        InsertOutcome::Duplicate {
            existing_id: first.id.clone()
        }
    );

    let other_body = event(None, b"different", 3_000);
    assert!(matches!(
        storage.insert_event(&other_body).await.unwrap(),
        InsertOutcome::Inserted { .. }
    ));
    assert_eq!(count_events(&storage).await, 2);
}

#[tokio::test]
async fn claims_pending_once() {
    let storage = Storage::open_in_memory().await.unwrap();
    storage
        .insert_event(&event(Some("a"), b"a", 1_000))
        .await
        .unwrap();
    storage
        .insert_event(&event(Some("b"), b"b", 1_000))
        .await
        .unwrap();

    let claimed = storage.claim_due(1_000, 10).await.unwrap();
    assert_eq!(claimed.len(), 2);
    assert!(
        claimed
            .iter()
            .all(|event| event.status == EventStatus::Delivering)
    );

    assert!(storage.claim_due(1_000, 10).await.unwrap().is_empty());
}

#[tokio::test]
async fn only_claims_retries_that_are_due() {
    let storage = Storage::open_in_memory().await.unwrap();
    let event = event(Some("a"), b"a", 1_000);
    storage.insert_event(&event).await.unwrap();

    assert_eq!(storage.claim_due(1_000, 10).await.unwrap().len(), 1);
    storage
        .schedule_retry(&event.id, 1, 5_000, 1_000)
        .await
        .unwrap();

    assert!(storage.claim_due(4_999, 10).await.unwrap().is_empty());
    assert_eq!(storage.claim_due(5_000, 10).await.unwrap().len(), 1);
}

#[tokio::test]
async fn delivered_events_are_not_claimed() {
    let storage = Storage::open_in_memory().await.unwrap();
    let event = event(Some("a"), b"a", 1_000);
    storage.insert_event(&event).await.unwrap();
    storage.claim_due(1_000, 10).await.unwrap();
    storage.mark_delivered(&event.id, 1, 1_100).await.unwrap();

    assert!(storage.claim_due(2_000, 10).await.unwrap().is_empty());
    assert_eq!(
        storage.get_event(&event.id).await.unwrap().unwrap().status,
        EventStatus::Delivered
    );
}

#[tokio::test]
async fn records_delivery_attempts() {
    let storage = Storage::open_in_memory().await.unwrap();
    let event = event(Some("a"), b"a", 1_000);
    storage.insert_event(&event).await.unwrap();

    storage
        .record_delivery(&DeliveryLog {
            event_id: event.id.clone(),
            attempt: 1,
            started_at_ms: 1_000,
            finished_at_ms: 1_250,
            outcome: DeliveryOutcome::Retry,
            status_code: Some(503),
            error: Some("upstream error".to_owned()),
        })
        .await
        .unwrap();

    let (count, latency): (i64, i64) =
        sqlx::query_as("SELECT COUNT(*), MAX(latency_ms) FROM delivery_logs WHERE event_id = ?")
            .bind(event.id.as_str())
            .fetch_one(storage.pool())
            .await
            .unwrap();

    assert_eq!(count, 1);
    assert_eq!(latency, 250);
}

#[tokio::test]
async fn replay_requires_actor_and_requeues() {
    let storage = Storage::open_in_memory().await.unwrap();
    let event = event(Some("a"), b"a", 1_000);
    storage.insert_event(&event).await.unwrap();
    storage.claim_due(1_000, 10).await.unwrap();
    storage.mark_dead(&event.id, 5, 2_000).await.unwrap();

    let audit = storage
        .request_replay(&event.id, "admin@example.com", 3_000)
        .await
        .unwrap();
    assert_eq!(audit.actor, "admin@example.com");

    let replayed = storage.get_event(&event.id).await.unwrap().unwrap();
    assert_eq!(replayed.status, EventStatus::Pending);
    assert_eq!(replayed.attempts, 0);
    assert_eq!(replayed.deliver_by_ms, 3_000 + DEFAULT_MAX_TOTAL_MS);

    assert!(
        storage
            .request_replay(&event.id, "  ", 4_000)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn requeues_stale_delivering_events() {
    let storage = Storage::open_in_memory().await.unwrap();
    let event = event(Some("a"), b"a", 1_000);
    storage.insert_event(&event).await.unwrap();
    storage.claim_due(1_000, 10).await.unwrap();

    let requeued = storage.requeue_stale_delivering(2_000, 500).await.unwrap();
    assert_eq!(requeued, 1);
    assert_eq!(
        storage.get_event(&event.id).await.unwrap().unwrap().status,
        EventStatus::Retrying
    );
}

#[tokio::test]
async fn requeues_recent_delivering_events_at_startup() {
    let storage = Storage::open_in_memory().await.unwrap();
    let event = event(Some("a"), b"a", 1_000);
    storage.insert_event(&event).await.unwrap();
    storage.claim_due(1_000, 10).await.unwrap();

    // Claimed a moment ago: the age-based sweep leaves it alone...
    assert_eq!(
        storage
            .requeue_stale_delivering(1_001, 300_000)
            .await
            .unwrap(),
        0
    );
    // ...but at startup nothing is in flight, so it must come back.
    assert_eq!(storage.requeue_all_delivering(1_001).await.unwrap(), 1);
    let stored = storage.get_event(&event.id).await.unwrap().unwrap();
    assert_eq!(stored.status, EventStatus::Retrying);
    assert_eq!(storage.claim_due(1_001, 10).await.unwrap().len(), 1);
}

#[tokio::test]
async fn queue_stats_count_delivering_events() {
    let storage = Storage::open_in_memory().await.unwrap();
    storage
        .insert_event(&event(Some("a"), b"a", 1_000))
        .await
        .unwrap();
    storage.claim_due(1_000, 10).await.unwrap();

    let stats = storage.queue_stats().await.unwrap();
    assert_eq!(stats.pending, 0);
    assert_eq!(stats.delivering, 1);
    assert_eq!(stats.depth(), 1);
    assert_eq!(stats.oldest_pending_at_ms, Some(1_000));
}

#[tokio::test]
async fn stores_traceparent_and_original_headers() {
    let storage = Storage::open_in_memory().await.unwrap();
    let headers = vec![
        ("x-signature".to_owned(), "abc".to_owned()),
        ("x-timestamp".to_owned(), "1700000000000".to_owned()),
    ];
    let event = event(Some("a"), b"a", 1_000)
        .with_traceparent("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
        .with_original_headers(headers.clone());
    storage.insert_event(&event).await.unwrap();

    let stored = storage.get_event(&event.id).await.unwrap().unwrap();
    assert_eq!(stored.traceparent, event.traceparent);
    assert_eq!(stored.original_headers, headers);
}

#[tokio::test]
async fn migrates_a_database_created_before_new_columns() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.db");

    // A database as the first release created it: base schema, user_version 0.
    {
        let pool = sqlx::SqlitePool::connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true),
        )
        .await
        .unwrap();
        sqlx::raw_sql(include_str!("../src/schema.sql"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO webhook_events (id, provider, dedup_value, raw_body, received_at_ms,
                 status, deliver_by_ms, updated_at_ms)
             VALUES ('old-1', 'mengantar', 'd', x'7b7d', 1, 'PENDING', 2, 1)",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;
    }

    let storage = Storage::open(&path).await.unwrap();
    let old = storage
        .get_event(&domain::EventId::from_raw("old-1"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(old.traceparent, None);
    assert!(old.original_headers.is_empty());

    // Reopening must not re-run migrations.
    drop(storage);
    Storage::open(&path).await.unwrap();
}

#[tokio::test]
async fn reports_queue_stats_and_pings() {
    let storage = Storage::open_in_memory().await.unwrap();
    assert_eq!(
        storage.queue_stats().await.unwrap(),
        QueueStats {
            pending: 0,
            retrying: 0,
            delivering: 0,
            dead: 0,
            oldest_pending_at_ms: None,
        }
    );

    let first = event(Some("a"), b"a", 1_000);
    let second = event(Some("b"), b"b", 2_000);
    storage.insert_event(&first).await.unwrap();
    storage.insert_event(&second).await.unwrap();
    storage.mark_dead(&second.id, 3, 3_000).await.unwrap();

    let stats = storage.queue_stats().await.unwrap();
    assert_eq!(stats.pending, 1);
    assert_eq!(stats.retrying, 0);
    assert_eq!(stats.dead, 1);
    assert_eq!(stats.oldest_pending_at_ms, Some(1_000));
    assert_eq!(stats.depth(), 1);

    storage
        .schedule_retry(&first.id, 1, 5_000, 3_000)
        .await
        .unwrap();
    let stats = storage.queue_stats().await.unwrap();
    assert_eq!(stats.pending, 0);
    assert_eq!(stats.retrying, 1);
    assert_eq!(stats.depth(), 1);
    assert_eq!(stats.oldest_pending_at_ms, Some(1_000));

    storage.ping().await.unwrap();
}
