//! SQLite persistence for airlock-relay.
//!
//! Durability is the whole point here: connections use `journal_mode=WAL` and
//! `synchronous=FULL`, and providers only receive a 2xx after the event has
//! been committed.

mod browse;
mod error;

use std::path::Path;
use std::time::Duration;

use domain::{
    DEFAULT_MAX_TOTAL_MS, DeliveryOutcome, EventId, EventStatus, Provider, ReplayAudit,
    WebhookEvent,
};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};

pub use browse::{
    DeliveryAttempt, EventCursor, EventFilter, EventPage, EventSummary, MAX_PAGE, StatusCount,
};
pub use error::StorageError;

const EVENT_COLUMNS: &str = "id, provider, provider_event_id, raw_body, received_at_ms, \
     status, attempts, next_retry_at_ms, deliver_by_ms, traceparent, original_headers";

/// Schema changes after the base schema, applied in order and tracked with
/// `PRAGMA user_version`. Append only; never edit a released step.
const MIGRATIONS: &[&str] = &[
    // 1: trace propagation and original provider headers.
    "ALTER TABLE webhook_events ADD COLUMN traceparent TEXT;
     ALTER TABLE webhook_events ADD COLUMN original_headers TEXT NOT NULL DEFAULT '[]';",
    // 2: retention finds settled events by when they settled.
    // Not a partial index: SQLite cannot match one against `status = ?`.
    "CREATE INDEX IF NOT EXISTS idx_webhook_events_status_updated
         ON webhook_events (status, updated_at_ms);",
    // 3: the admin UI lists events newest first, optionally by status.
    "CREATE INDEX IF NOT EXISTS idx_webhook_events_received
         ON webhook_events (received_at_ms, id);
     CREATE INDEX IF NOT EXISTS idx_webhook_events_status_received
         ON webhook_events (status, received_at_ms, id);",
];

/// Rows deleted per statement by [`Storage::purge_settled`], so one purge
/// never holds the write lock long enough to stall ingest.
const PURGE_BATCH: i64 = 500;

/// What one [`Storage::purge_settled`] run deleted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PurgeReport {
    /// Delivered events removed.
    pub delivered: u64,
    /// Dead (DLQ) events removed.
    pub dead: u64,
}

/// Result of inserting an inbound event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InsertOutcome {
    /// The event is new and was stored.
    Inserted { id: EventId },
    /// The same `(provider, dedup value)` was already stored.
    Duplicate { existing_id: EventId },
}

/// One delivery attempt, recorded per try.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryLog {
    pub event_id: EventId,
    pub attempt: u32,
    pub started_at_ms: i64,
    pub finished_at_ms: i64,
    pub outcome: DeliveryOutcome,
    pub status_code: Option<u16>,
    pub error: Option<String>,
}

/// Aggregate queue state used by metrics and health checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueStats {
    /// Events waiting for their first delivery.
    pub pending: i64,
    /// Events waiting for their next retry.
    pub retrying: i64,
    /// Events claimed by the worker and not yet settled. Normally short-lived;
    /// a growing count means deliveries are stuck.
    pub delivering: i64,
    /// Events in the DLQ.
    pub dead: i64,
    /// Receive time of the oldest event that still needs delivery.
    pub oldest_pending_at_ms: Option<i64>,
}

impl QueueStats {
    /// Events still awaiting delivery (`pending + retrying + delivering`).
    #[must_use]
    pub const fn depth(self) -> i64 {
        self.pending + self.retrying + self.delivering
    }
}

/// Handle to the SQLite database.
#[derive(Debug, Clone)]
pub struct Storage {
    pool: SqlitePool,
}

impl Storage {
    /// Open (or create) the database at `path` and apply the schema.
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .busy_timeout(Duration::from_secs(5))
            .foreign_keys(true);

        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .connect_with(options)
            .await?;

        Self::from_pool(pool).await
    }

    /// Open a private in-memory database, useful for tests.
    pub async fn open_in_memory() -> Result<Self, StorageError> {
        let options = SqliteConnectOptions::new()
            .filename(":memory:")
            .synchronous(SqliteSynchronous::Full)
            .busy_timeout(Duration::from_secs(5))
            .foreign_keys(true);

        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .connect_with(options)
            .await?;

        Self::from_pool(pool).await
    }

    async fn from_pool(pool: SqlitePool) -> Result<Self, StorageError> {
        sqlx::raw_sql(include_str!("schema.sql"))
            .execute(&pool)
            .await?;
        migrate(&pool).await?;
        Ok(Self { pool })
    }

    /// Access the underlying pool (metrics, migrations, tests).
    #[must_use]
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Store an inbound event, deduplicating by `(provider, dedup value)`.
    pub async fn insert_event(&self, event: &WebhookEvent) -> Result<InsertOutcome, StorageError> {
        let dedup = event.dedup_value();
        let mut tx = self.pool.begin().await?;

        let existing = sqlx::query_scalar::<_, String>(
            "SELECT event_id FROM idempotency_keys WHERE provider = ? AND key = ?",
        )
        .bind(event.provider.as_str())
        .bind(dedup.as_str())
        .fetch_optional(&mut *tx)
        .await?;

        if let Some(existing) = existing {
            tx.rollback().await?;
            return Ok(InsertOutcome::Duplicate {
                existing_id: EventId::from_raw(existing),
            });
        }

        sqlx::query(
            "INSERT INTO webhook_events (
                 id, provider, provider_event_id, dedup_value, raw_body,
                 received_at_ms, status, attempts, next_retry_at_ms,
                 deliver_by_ms, updated_at_ms, traceparent, original_headers
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(event.id.as_str())
        .bind(event.provider.as_str())
        .bind(event.provider_event_id.as_deref())
        .bind(dedup.as_str())
        .bind(event.raw_body.as_slice())
        .bind(event.received_at_ms)
        .bind(event.status.as_str())
        .bind(i64::from(event.attempts))
        .bind(event.next_retry_at_ms)
        .bind(event.deliver_by_ms)
        .bind(event.received_at_ms)
        .bind(event.traceparent.as_deref())
        .bind(encode_headers(&event.original_headers))
        .execute(&mut *tx)
        .await?;

        let inserted = sqlx::query_scalar::<_, String>(
            "INSERT INTO idempotency_keys (provider, key, event_id, created_at_ms)
             VALUES (?, ?, ?, ?)
             ON CONFLICT (provider, key) DO NOTHING
             RETURNING event_id",
        )
        .bind(event.provider.as_str())
        .bind(dedup.as_str())
        .bind(event.id.as_str())
        .bind(event.received_at_ms)
        .fetch_optional(&mut *tx)
        .await?;

        match inserted {
            Some(_) => {
                tx.commit().await?;
                Ok(InsertOutcome::Inserted {
                    id: event.id.clone(),
                })
            }
            None => {
                tx.rollback().await?;
                let existing = sqlx::query_scalar::<_, String>(
                    "SELECT event_id FROM idempotency_keys WHERE provider = ? AND key = ?",
                )
                .bind(event.provider.as_str())
                .bind(dedup.as_str())
                .fetch_one(&self.pool)
                .await?;
                Ok(InsertOutcome::Duplicate {
                    existing_id: EventId::from_raw(existing),
                })
            }
        }
    }

    /// Load an event by id.
    pub async fn get_event(&self, id: &EventId) -> Result<Option<WebhookEvent>, StorageError> {
        let query = format!("SELECT {EVENT_COLUMNS} FROM webhook_events WHERE id = ?");
        let row = sqlx::query(&query)
            .bind(id.as_str())
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(map_event).transpose()
    }

    /// Atomically claim up to `limit` due events and mark them `DELIVERING`.
    ///
    /// Due means `PENDING`, or `RETRYING` whose `next_retry_at_ms <= now_ms`.
    pub async fn claim_due(
        &self,
        now_ms: i64,
        limit: u32,
    ) -> Result<Vec<WebhookEvent>, StorageError> {
        let query = format!(
            "UPDATE webhook_events
             SET status = 'DELIVERING', updated_at_ms = ?
             WHERE id IN (
                 SELECT id FROM webhook_events
                 WHERE status = 'PENDING'
                    OR (status = 'RETRYING'
                        AND next_retry_at_ms IS NOT NULL
                        AND next_retry_at_ms <= ?)
                 ORDER BY COALESCE(next_retry_at_ms, received_at_ms)
                 LIMIT ?
             )
             RETURNING {EVENT_COLUMNS}"
        );

        let rows = sqlx::query(&query)
            .bind(now_ms)
            .bind(now_ms)
            .bind(i64::from(limit))
            .fetch_all(&self.pool)
            .await?;

        rows.iter().map(map_event).collect()
    }

    /// Mark an event as delivered.
    pub async fn mark_delivered(
        &self,
        id: &EventId,
        attempts: u32,
        now_ms: i64,
    ) -> Result<(), StorageError> {
        let result = sqlx::query(
            "UPDATE webhook_events
             SET status = 'DELIVERED', attempts = ?, next_retry_at_ms = NULL, updated_at_ms = ?
             WHERE id = ?",
        )
        .bind(i64::from(attempts))
        .bind(now_ms)
        .bind(id.as_str())
        .execute(&self.pool)
        .await?;

        ensure_found(result.rows_affected(), id)
    }

    /// Mark an event as waiting for a retry.
    pub async fn schedule_retry(
        &self,
        id: &EventId,
        attempts: u32,
        next_retry_at_ms: i64,
        now_ms: i64,
    ) -> Result<(), StorageError> {
        let result = sqlx::query(
            "UPDATE webhook_events
             SET status = 'RETRYING', attempts = ?, next_retry_at_ms = ?, updated_at_ms = ?
             WHERE id = ?",
        )
        .bind(i64::from(attempts))
        .bind(next_retry_at_ms)
        .bind(now_ms)
        .bind(id.as_str())
        .execute(&self.pool)
        .await?;

        ensure_found(result.rows_affected(), id)
    }

    /// Mark an event as permanently failed (DLQ).
    pub async fn mark_dead(
        &self,
        id: &EventId,
        attempts: u32,
        now_ms: i64,
    ) -> Result<(), StorageError> {
        let result = sqlx::query(
            "UPDATE webhook_events
             SET status = 'DEAD', attempts = ?, next_retry_at_ms = NULL, updated_at_ms = ?
             WHERE id = ?",
        )
        .bind(i64::from(attempts))
        .bind(now_ms)
        .bind(id.as_str())
        .execute(&self.pool)
        .await?;

        ensure_found(result.rows_affected(), id)
    }

    /// Append a delivery attempt.
    pub async fn record_delivery(&self, log: &DeliveryLog) -> Result<(), StorageError> {
        let latency_ms = (log.finished_at_ms - log.started_at_ms).max(0);
        sqlx::query(
            "INSERT INTO delivery_logs (
                 event_id, attempt, started_at_ms, finished_at_ms, latency_ms,
                 outcome, status_code, error
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(log.event_id.as_str())
        .bind(i64::from(log.attempt))
        .bind(log.started_at_ms)
        .bind(log.finished_at_ms)
        .bind(latency_ms)
        .bind(log.outcome.as_str())
        .bind(log.status_code.map(i64::from))
        .bind(log.error.as_deref())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Requeue a dead (or any) event for manual replay and record who did it.
    pub async fn request_replay(
        &self,
        id: &EventId,
        actor: &str,
        now_ms: i64,
    ) -> Result<ReplayAudit, StorageError> {
        let audit = ReplayAudit::new(id.clone(), actor, now_ms)?;
        let mut tx = self.pool.begin().await?;

        let result = sqlx::query(
            "UPDATE webhook_events
             SET status = 'PENDING', attempts = 0, next_retry_at_ms = NULL,
                 deliver_by_ms = ?, updated_at_ms = ?
             WHERE id = ?",
        )
        .bind(now_ms.saturating_add(DEFAULT_MAX_TOTAL_MS))
        .bind(now_ms)
        .bind(id.as_str())
        .execute(&mut *tx)
        .await?;

        ensure_found(result.rows_affected(), id)?;

        sqlx::query(
            "INSERT INTO replay_audits (event_id, actor, requested_at_ms) VALUES (?, ?, ?)",
        )
        .bind(id.as_str())
        .bind(audit.actor.as_str())
        .bind(now_ms)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(audit)
    }

    /// Delete settled events older than the given cutoffs, with their
    /// delivery logs, replay audits and dedup keys (`ON DELETE CASCADE`).
    ///
    /// `delivered_before_ms` applies to `DELIVERED` events and
    /// `dead_before_ms` to `DEAD` ones, both compared with the time the event
    /// settled (`updated_at_ms`). `None` keeps that status forever. Events
    /// still awaiting delivery are never deleted. Deletes run in batches.
    pub async fn purge_settled(
        &self,
        delivered_before_ms: Option<i64>,
        dead_before_ms: Option<i64>,
    ) -> Result<PurgeReport, StorageError> {
        let mut report = PurgeReport::default();
        if let Some(cutoff) = delivered_before_ms {
            report.delivered = self.purge_status("DELIVERED", cutoff).await?;
        }
        if let Some(cutoff) = dead_before_ms {
            report.dead = self.purge_status("DEAD", cutoff).await?;
        }
        Ok(report)
    }

    async fn purge_status(&self, status: &str, before_ms: i64) -> Result<u64, StorageError> {
        let mut total = 0;
        loop {
            let deleted = sqlx::query(
                "DELETE FROM webhook_events WHERE id IN (
                     SELECT id FROM webhook_events
                     WHERE status = ? AND updated_at_ms < ?
                     LIMIT ?
                 )",
            )
            .bind(status)
            .bind(before_ms)
            .bind(PURGE_BATCH)
            .execute(&self.pool)
            .await?
            .rows_affected();
            total += deleted;
            // Each batch releases the single pooled connection, so ingest and
            // the worker get their turn in between.
            if deleted < PURGE_BATCH as u64 {
                return Ok(total);
            }
        }
    }

    /// Return every `DELIVERING` event to `RETRYING`, due immediately.
    ///
    /// Only safe when no worker is mid-delivery, i.e. at startup of the single
    /// worker: any `DELIVERING` row then was left behind by a crash or restart,
    /// however recent. Returns how many rows were requeued.
    pub async fn requeue_all_delivering(&self, now_ms: i64) -> Result<u64, StorageError> {
        let result = sqlx::query(
            "UPDATE webhook_events
             SET status = 'RETRYING', next_retry_at_ms = ?, updated_at_ms = ?
             WHERE status = 'DELIVERING'",
        )
        .bind(now_ms)
        .bind(now_ms)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected())
    }

    /// Return events stuck in `DELIVERING` for at least `stale_after_ms` to
    /// `RETRYING`, e.g. when a status update failed after a delivery attempt.
    ///
    /// Returns how many rows were requeued.
    pub async fn requeue_stale_delivering(
        &self,
        now_ms: i64,
        stale_after_ms: i64,
    ) -> Result<u64, StorageError> {
        let result = sqlx::query(
            "UPDATE webhook_events
             SET status = 'RETRYING', next_retry_at_ms = ?, updated_at_ms = ?
             WHERE status = 'DELIVERING' AND updated_at_ms <= ?",
        )
        .bind(now_ms)
        .bind(now_ms)
        .bind(now_ms.saturating_sub(stale_after_ms))
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected())
    }

    /// Aggregate queue state for metrics and health checks.
    pub async fn queue_stats(&self) -> Result<QueueStats, StorageError> {
        let row = sqlx::query(
            "SELECT
                 COALESCE(SUM(CASE WHEN status = 'PENDING' THEN 1 ELSE 0 END), 0) AS pending,
                 COALESCE(SUM(CASE WHEN status = 'RETRYING' THEN 1 ELSE 0 END), 0) AS retrying,
                 COALESCE(SUM(CASE WHEN status = 'DELIVERING' THEN 1 ELSE 0 END), 0) AS delivering,
                 COALESCE(SUM(CASE WHEN status = 'DEAD' THEN 1 ELSE 0 END), 0) AS dead,
                 MIN(CASE WHEN status IN ('PENDING', 'RETRYING', 'DELIVERING')
                          THEN received_at_ms END) AS oldest
             FROM webhook_events",
        )
        .fetch_one(&self.pool)
        .await?;

        Ok(QueueStats {
            pending: row.try_get("pending")?,
            retrying: row.try_get("retrying")?,
            delivering: row.try_get("delivering")?,
            dead: row.try_get("dead")?,
            oldest_pending_at_ms: row.try_get("oldest")?,
        })
    }

    /// Cheap liveness probe for the database connection.
    pub async fn ping(&self) -> Result<(), StorageError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }
}

fn map_event(row: &sqlx::sqlite::SqliteRow) -> Result<WebhookEvent, StorageError> {
    let provider: String = row.try_get("provider")?;
    let status: String = row.try_get("status")?;
    let attempts: i64 = row.try_get("attempts")?;

    Ok(WebhookEvent {
        id: EventId::from_raw(row.try_get::<String, _>("id")?),
        provider: provider
            .parse::<Provider>()
            .map_err(|_| StorageError::CorruptRow("provider"))?,
        provider_event_id: row.try_get("provider_event_id")?,
        raw_body: row.try_get("raw_body")?,
        received_at_ms: row.try_get("received_at_ms")?,
        status: status
            .parse::<EventStatus>()
            .map_err(|_| StorageError::CorruptRow("status"))?,
        attempts: u32::try_from(attempts).map_err(|_| StorageError::CorruptRow("attempts"))?,
        next_retry_at_ms: row.try_get("next_retry_at_ms")?,
        deliver_by_ms: row.try_get("deliver_by_ms")?,
        traceparent: row.try_get("traceparent")?,
        original_headers: decode_headers(&row.try_get::<String, _>("original_headers")?)?,
    })
}

async fn migrate(pool: &SqlitePool) -> Result<(), StorageError> {
    let mut tx = pool.begin().await?;
    let version: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&mut *tx)
        .await?;
    let applied = usize::try_from(version.max(0)).unwrap_or(usize::MAX);

    for (index, step) in MIGRATIONS.iter().enumerate().skip(applied) {
        sqlx::raw_sql(step).execute(&mut *tx).await?;
        // PRAGMA does not accept bound parameters.
        sqlx::raw_sql(&format!("PRAGMA user_version = {}", index + 1))
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;
    Ok(())
}

fn encode_headers(headers: &[(String, String)]) -> String {
    serde_json::to_string(headers).unwrap_or_else(|_| "[]".to_owned())
}

fn decode_headers(raw: &str) -> Result<Vec<(String, String)>, StorageError> {
    serde_json::from_str(raw).map_err(|_| StorageError::CorruptRow("original_headers"))
}

fn ensure_found(rows_affected: u64, id: &EventId) -> Result<(), StorageError> {
    if rows_affected == 0 {
        Err(StorageError::NotFound(id.to_string()))
    } else {
        Ok(())
    }
}
