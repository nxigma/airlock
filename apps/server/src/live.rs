//! Live change feed for the admin UI (`GET /api/stream`, Server-Sent Events).
//!
//! Ingest, the delivery worker, replays and retention publish small JSON
//! messages; each connected UI applies them without polling. Messages carry
//! only ids, statuses and counts: never bodies or headers. A UI that falls
//! behind (a lagging receiver skips messages) or reconnects reloads its view,
//! so the feed is a hint, never the source of truth.

use delivery::{AttemptRecord, DeliveryObserver};
use domain::DeliveryOutcome;
use rustnx::web::SseEvent;
use serde_json::{Value, json};
use tokio::sync::broadcast;

/// Messages buffered per subscriber before it starts skipping.
const CAPACITY: usize = 1_024;

#[derive(Clone)]
pub struct LiveFeed {
    sender: broadcast::Sender<SseEvent>,
}

impl Default for LiveFeed {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveFeed {
    #[must_use]
    pub fn new() -> Self {
        Self {
            sender: broadcast::channel(CAPACITY).0,
        }
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<SseEvent> {
        self.sender.subscribe()
    }

    /// Publish `data` as an SSE event named `kind`. A no-op when nobody listens.
    pub fn publish(&self, kind: &str, data: &Value) {
        if self.sender.receiver_count() == 0 {
            return;
        }
        // Serializing a `Value` cannot fail.
        if let Ok(event) = SseEvent::json(data) {
            let _ = self.sender.send(event.event(kind));
        }
    }

    /// A webhook was stored.
    pub fn ingested(&self, event: &domain::WebhookEvent) {
        self.publish(
            "ingested",
            &json!({
                "id": event.id.as_str(),
                "provider": event.provider.as_str(),
                "status": event.status.as_str(),
                "attempts": event.attempts,
                "received_at_ms": event.received_at_ms,
                "updated_at_ms": event.received_at_ms,
                "next_retry_at_ms": event.next_retry_at_ms,
                "body_bytes": event.raw_body.len(),
                "last_status_code": null,
                "last_error": null,
            }),
        );
    }

    /// One event was requeued by an admin.
    pub fn replayed(&self, event_id: &str, actor: &str) {
        self.publish(
            "replayed",
            &json!({ "id": event_id, "status": "PENDING", "attempts": 0, "actor": actor }),
        );
    }

    /// A DLQ (or one provider's) was requeued.
    pub fn dlq_replayed(&self, provider: Option<&str>, requeued: u64) {
        self.publish(
            "dlq_replayed",
            &json!({ "provider": provider, "requeued": requeued }),
        );
    }

    /// Retention deleted events.
    pub fn purged(&self, delivered: u64, dead: u64) {
        self.publish("purged", &json!({ "delivered": delivered, "dead": dead }));
    }
}

/// Publishes every delivery attempt as an `attempt` message with the event's
/// new status.
impl DeliveryObserver for LiveFeed {
    fn on_attempt(&self, record: &AttemptRecord<'_>) {
        let status = match record.outcome {
            DeliveryOutcome::Delivered => "DELIVERED",
            DeliveryOutcome::Retry if record.exhausted => "DEAD",
            DeliveryOutcome::Retry => "RETRYING",
            DeliveryOutcome::Dead => "DEAD",
        };
        self.publish(
            "attempt",
            &json!({
                "id": record.event.id.as_str(),
                "provider": record.event.provider.as_str(),
                "status": status,
                "attempts": record.attempt,
                "last_status_code": record.status_code,
                "last_error": record.error,
                "next_retry_at_ms": record.next_retry_at_ms,
                "duration_ms": record.duration_ms,
            }),
        );
    }
}

/// Fans one attempt out to several observers (metrics and the live feed).
pub struct Observers(pub Vec<Box<dyn DeliveryObserver>>);

impl DeliveryObserver for Observers {
    fn on_attempt(&self, record: &AttemptRecord<'_>) {
        for observer in &self.0 {
            observer.on_attempt(record);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::{Provider, WebhookEvent};

    fn event() -> WebhookEvent {
        WebhookEvent::with_default_deadline(
            Provider::new("mengantar").unwrap(),
            None,
            b"{}".to_vec(),
            1,
        )
    }

    fn record<'a>(
        event: &'a WebhookEvent,
        outcome: DeliveryOutcome,
        exhausted: bool,
    ) -> AttemptRecord<'a> {
        AttemptRecord {
            event,
            attempt: 3,
            outcome,
            exhausted,
            status_code: Some(503),
            error: None,
            next_retry_at_ms: Some(99),
            duration_ms: 12,
        }
    }

    fn next(receiver: &mut broadcast::Receiver<SseEvent>) -> String {
        String::from_utf8(receiver.try_recv().unwrap().encode().to_vec()).unwrap()
    }

    #[test]
    fn publishes_attempts_with_the_new_status() {
        let feed = LiveFeed::new();
        let mut receiver = feed.subscribe();
        let event = event();

        feed.on_attempt(&record(&event, DeliveryOutcome::Retry, false));
        let message = next(&mut receiver);
        assert!(message.starts_with("event: attempt\n"), "{message}");
        assert!(message.contains(r#""status":"RETRYING""#), "{message}");
        assert!(message.contains(r#""next_retry_at_ms":99"#), "{message}");

        feed.on_attempt(&record(&event, DeliveryOutcome::Retry, true));
        assert!(next(&mut receiver).contains(r#""status":"DEAD""#));
    }

    #[test]
    fn ingested_carries_no_body_or_headers() {
        let feed = LiveFeed::new();
        let mut receiver = feed.subscribe();
        let event = event().with_original_headers(vec![("x-sig".into(), "secret".into())]);

        feed.ingested(&event);
        let message = next(&mut receiver);
        assert!(message.starts_with("event: ingested\n"), "{message}");
        assert!(message.contains(r#""body_bytes":2"#), "{message}");
        assert!(!message.contains("secret"), "{message}");
    }

    #[test]
    fn publishing_without_listeners_is_a_no_op() {
        LiveFeed::new().purged(1, 2);
    }
}
