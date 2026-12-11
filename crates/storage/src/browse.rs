//! Read queries and bulk actions for the admin UI.

use domain::{DEFAULT_MAX_TOTAL_MS, EventId, EventStatus, ReplayAudit};
use sqlx::Row;

use crate::{Storage, StorageError};

/// Largest page [`Storage::list_events`] returns.
pub const MAX_PAGE: u32 = 200;

/// One row of the event list: no body, no headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventSummary {
    pub id: EventId,
    pub provider: String,
    pub status: EventStatus,
    pub attempts: u32,
    pub received_at_ms: i64,
    pub updated_at_ms: i64,
    pub next_retry_at_ms: Option<i64>,
    pub body_bytes: i64,
    /// Status code of the latest attempt, if it got a response.
    pub last_status_code: Option<u16>,
    /// Error of the latest attempt, if it failed before a response.
    pub last_error: Option<String>,
}

/// Position after the last row of a page: newest first, ties broken by id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventCursor {
    pub received_at_ms: i64,
    pub id: String,
}

impl EventCursor {
    /// Opaque text form, `<received_at_ms>.<id>`.
    #[must_use]
    pub fn encode(&self) -> String {
        format!("{}.{}", self.received_at_ms, self.id)
    }

    /// Parse [`EventCursor::encode`]'s output; `None` if malformed.
    #[must_use]
    pub fn decode(raw: &str) -> Option<Self> {
        let (ms, id) = raw.split_once('.')?;
        let received_at_ms = ms.parse().ok()?;
        (!id.is_empty()).then(|| Self {
            received_at_ms,
            id: id.to_owned(),
        })
    }
}

/// Filters for [`Storage::list_events`].
#[derive(Debug, Clone, Default)]
pub struct EventFilter {
    pub status: Option<EventStatus>,
    pub provider: Option<String>,
    /// Only events received at or after this time.
    pub received_from_ms: Option<i64>,
    /// Only events received before this time.
    pub received_to_ms: Option<i64>,
    /// Continue after this row.
    pub after: Option<EventCursor>,
    /// Page size, clamped to `1..=MAX_PAGE`.
    pub limit: u32,
}

/// One page of events and the cursor for the next, if there is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventPage {
    pub events: Vec<EventSummary>,
    pub next: Option<EventCursor>,
}

/// One recorded delivery attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryAttempt {
    pub attempt: u32,
    pub started_at_ms: i64,
    pub finished_at_ms: i64,
    pub latency_ms: i64,
    /// `DELIVERED`, `RETRY` or `DEAD`.
    pub outcome: String,
    pub status_code: Option<u16>,
    pub error: Option<String>,
}

/// Number of events per provider and status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusCount {
    pub provider: String,
    pub status: EventStatus,
    pub count: i64,
}

impl Storage {
    /// List events newest first, with keyset pagination.
    pub async fn list_events(&self, filter: &EventFilter) -> Result<EventPage, StorageError> {
        let limit = filter.limit.clamp(1, MAX_PAGE);
        let mut query = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
            "SELECT e.id, e.provider, e.status, e.attempts, e.received_at_ms, e.updated_at_ms,
                    e.next_retry_at_ms, length(e.raw_body) AS body_bytes,
                    l.status_code AS last_status_code, l.error AS last_error
             FROM webhook_events e
             LEFT JOIN delivery_logs l ON l.id = (
                 SELECT MAX(d.id) FROM delivery_logs d WHERE d.event_id = e.id
             )
             WHERE 1 = 1",
        );
        if let Some(status) = filter.status {
            query.push(" AND e.status = ").push_bind(status.as_str());
        }
        if let Some(provider) = &filter.provider {
            query.push(" AND e.provider = ").push_bind(provider.clone());
        }
        if let Some(from) = filter.received_from_ms {
            query.push(" AND e.received_at_ms >= ").push_bind(from);
        }
        if let Some(to) = filter.received_to_ms {
            query.push(" AND e.received_at_ms < ").push_bind(to);
        }
        if let Some(after) = &filter.after {
            query
                .push(" AND (e.received_at_ms < ")
                .push_bind(after.received_at_ms)
                .push(" OR (e.received_at_ms = ")
                .push_bind(after.received_at_ms)
                .push(" AND e.id < ")
                .push_bind(after.id.clone())
                .push("))");
        }
        // One extra row tells whether there is a next page.
        query
            .push(" ORDER BY e.received_at_ms DESC, e.id DESC LIMIT ")
            .push_bind(i64::from(limit) + 1);

        let rows = query.build().fetch_all(&self.pool).await?;
        let mut events = rows
            .iter()
            .map(map_summary)
            .collect::<Result<Vec<_>, _>>()?;

        let next = if events.len() > limit as usize {
            events.truncate(limit as usize);
            events.last().map(|last| EventCursor {
                received_at_ms: last.received_at_ms,
                id: last.id.as_str().to_owned(),
            })
        } else {
            None
        };
        Ok(EventPage { events, next })
    }

    /// Every delivery attempt of an event, oldest first.
    pub async fn delivery_attempts(
        &self,
        id: &EventId,
    ) -> Result<Vec<DeliveryAttempt>, StorageError> {
        let rows = sqlx::query(
            "SELECT attempt, started_at_ms, finished_at_ms, latency_ms, outcome, status_code, error
             FROM delivery_logs WHERE event_id = ? ORDER BY id",
        )
        .bind(id.as_str())
        .fetch_all(&self.pool)
        .await?;

        rows.iter()
            .map(|row| {
                Ok(DeliveryAttempt {
                    attempt: u32::try_from(row.try_get::<i64, _>("attempt")?)
                        .map_err(|_| StorageError::CorruptRow("attempt"))?,
                    started_at_ms: row.try_get("started_at_ms")?,
                    finished_at_ms: row.try_get("finished_at_ms")?,
                    latency_ms: row.try_get("latency_ms")?,
                    outcome: row.try_get("outcome")?,
                    status_code: status_code(row.try_get("status_code")?)?,
                    error: row.try_get("error")?,
                })
            })
            .collect()
    }

    /// Replay requests for an event, oldest first.
    pub async fn replay_audits(&self, id: &EventId) -> Result<Vec<ReplayAudit>, StorageError> {
        let rows = sqlx::query(
            "SELECT actor, requested_at_ms FROM replay_audits WHERE event_id = ? ORDER BY id",
        )
        .bind(id.as_str())
        .fetch_all(&self.pool)
        .await?;

        rows.iter()
            .map(|row| {
                Ok(ReplayAudit {
                    event_id: id.clone(),
                    actor: row.try_get("actor")?,
                    requested_at_ms: row.try_get("requested_at_ms")?,
                })
            })
            .collect()
    }

    /// Event counts per provider and status.
    pub async fn status_counts(&self) -> Result<Vec<StatusCount>, StorageError> {
        let rows = sqlx::query(
            "SELECT provider, status, COUNT(*) AS count FROM webhook_events
             GROUP BY provider, status ORDER BY provider, status",
        )
        .fetch_all(&self.pool)
        .await?;

        rows.iter()
            .map(|row| {
                Ok(StatusCount {
                    provider: row.try_get("provider")?,
                    status: parse_status(row)?,
                    count: row.try_get("count")?,
                })
            })
            .collect()
    }

    /// Requeue every DLQ event, or only one provider's, and audit each with
    /// `actor`. Returns how many were requeued.
    pub async fn replay_dead(
        &self,
        provider: Option<&str>,
        actor: &str,
        now_ms: i64,
    ) -> Result<u64, StorageError> {
        // Validates the actor the same way a single replay does.
        ReplayAudit::new(EventId::from_raw("-"), actor, now_ms)?;
        let mut tx = self.pool.begin().await?;

        sqlx::query(
            "INSERT INTO replay_audits (event_id, actor, requested_at_ms)
             SELECT id, ?, ? FROM webhook_events
             WHERE status = 'DEAD' AND (? IS NULL OR provider = ?)",
        )
        .bind(actor.trim())
        .bind(now_ms)
        .bind(provider)
        .bind(provider)
        .execute(&mut *tx)
        .await?;

        let requeued = sqlx::query(
            "UPDATE webhook_events
             SET status = 'PENDING', attempts = 0, next_retry_at_ms = NULL,
                 deliver_by_ms = ?, updated_at_ms = ?
             WHERE status = 'DEAD' AND (? IS NULL OR provider = ?)",
        )
        .bind(now_ms.saturating_add(DEFAULT_MAX_TOTAL_MS))
        .bind(now_ms)
        .bind(provider)
        .bind(provider)
        .execute(&mut *tx)
        .await?
        .rows_affected();

        tx.commit().await?;
        Ok(requeued)
    }
}

fn map_summary(row: &sqlx::sqlite::SqliteRow) -> Result<EventSummary, StorageError> {
    Ok(EventSummary {
        id: EventId::from_raw(row.try_get::<String, _>("id")?),
        provider: row.try_get("provider")?,
        status: parse_status(row)?,
        attempts: u32::try_from(row.try_get::<i64, _>("attempts")?)
            .map_err(|_| StorageError::CorruptRow("attempts"))?,
        received_at_ms: row.try_get("received_at_ms")?,
        updated_at_ms: row.try_get("updated_at_ms")?,
        next_retry_at_ms: row.try_get("next_retry_at_ms")?,
        body_bytes: row.try_get("body_bytes")?,
        last_status_code: status_code(row.try_get("last_status_code")?)?,
        last_error: row.try_get("last_error")?,
    })
}

fn parse_status(row: &sqlx::sqlite::SqliteRow) -> Result<EventStatus, StorageError> {
    row.try_get::<String, _>("status")?
        .parse()
        .map_err(|_| StorageError::CorruptRow("status"))
}

fn status_code(raw: Option<i64>) -> Result<Option<u16>, StorageError> {
    raw.map(|code| u16::try_from(code).map_err(|_| StorageError::CorruptRow("status_code")))
        .transpose()
}
