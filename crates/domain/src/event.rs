use std::fmt;

use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{EventStatus, Provider, delivery::DEFAULT_MAX_TOTAL_MS};

/// Stable identifier for a stored webhook event.
///
/// This is the value sent to the downstream receiver as `webhook-id`, so it
/// must stay stable across retries and replays.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EventId(String);

impl EventId {
    /// Generate a new random (UUID v4) event id.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::new_v4().to_string())
    }

    /// Wrap an existing id, e.g. one loaded from storage.
    #[must_use]
    pub fn from_raw(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Borrow the id as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for EventId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A webhook event accepted by the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookEvent {
    pub id: EventId,
    pub provider: Provider,
    pub provider_event_id: Option<String>,
    pub raw_body: Vec<u8>,
    pub received_at_ms: i64,
    pub status: EventStatus,
    pub attempts: u32,
    pub next_retry_at_ms: Option<i64>,
    pub deliver_by_ms: i64,
    /// W3C `traceparent` of the ingress request, so delivery continues the
    /// same trace.
    pub traceparent: Option<String>,
    /// Headers the provider sent, in arrival order, kept for audit and
    /// forwarded downstream as `X-Relay-Original-*`.
    pub original_headers: Vec<(String, String)>,
}

impl WebhookEvent {
    /// Create a new pending event whose delivery deadline is
    /// `received_at_ms + max_total_ms`.
    #[must_use]
    pub fn new(
        provider: Provider,
        provider_event_id: Option<String>,
        raw_body: Vec<u8>,
        received_at_ms: i64,
        max_total_ms: i64,
    ) -> Self {
        Self {
            id: EventId::new(),
            provider,
            provider_event_id,
            raw_body,
            received_at_ms,
            status: EventStatus::Pending,
            attempts: 0,
            next_retry_at_ms: None,
            deliver_by_ms: received_at_ms.saturating_add(max_total_ms),
            traceparent: None,
            original_headers: Vec::new(),
        }
    }

    /// Attach the ingress request's W3C `traceparent`.
    #[must_use]
    pub fn with_traceparent(mut self, traceparent: impl Into<String>) -> Self {
        self.traceparent = Some(traceparent.into());
        self
    }

    /// Attach the provider's original request headers.
    #[must_use]
    pub fn with_original_headers(mut self, headers: Vec<(String, String)>) -> Self {
        self.original_headers = headers;
        self
    }

    /// Create a pending event with the default 24-hour deadline.
    #[must_use]
    pub fn with_default_deadline(
        provider: Provider,
        provider_event_id: Option<String>,
        raw_body: Vec<u8>,
        received_at_ms: i64,
    ) -> Self {
        Self::new(
            provider,
            provider_event_id,
            raw_body,
            received_at_ms,
            DEFAULT_MAX_TOTAL_MS,
        )
    }

    /// The value used for deduplication under `provider`.
    #[must_use]
    pub fn dedup_value(&self) -> String {
        dedup_value(self.provider_event_id.as_deref(), &self.raw_body)
    }
}

/// Deduplication value for `(provider, value)`.
///
/// Uses the provider event id when present; otherwise falls back to the
/// SHA-256 of the raw body. Empty or whitespace-only ids count as absent.
#[must_use]
pub fn dedup_value(provider_event_id: Option<&str>, raw_body: &[u8]) -> String {
    match provider_event_id.map(str::trim).filter(|id| !id.is_empty()) {
        Some(id) => id.to_owned(),
        None => sha256_hex(raw_body),
    }
}

/// Lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_known_value() {
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn prefers_provider_event_id() {
        assert_eq!(dedup_value(Some("ORD-123"), b"anything"), "ORD-123");
    }

    #[test]
    fn falls_back_to_body_hash() {
        let expected = sha256_hex(b"anything");
        assert_eq!(dedup_value(None, b"anything"), expected);
        assert_eq!(dedup_value(Some("   "), b"anything"), expected);
    }

    #[test]
    fn new_event_starts_pending_with_deadline() {
        let event = WebhookEvent::new(
            Provider::new("mengantar").unwrap(),
            None,
            b"body".to_vec(),
            1_000,
            86_400_000,
        );
        assert_eq!(event.status, EventStatus::Pending);
        assert_eq!(event.attempts, 0);
        assert_eq!(event.next_retry_at_ms, None);
        assert_eq!(event.deliver_by_ms, 1_000 + 86_400_000);
        assert!(!event.id.as_str().is_empty());
    }
}
