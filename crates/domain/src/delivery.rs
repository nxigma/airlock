//! Delivery outcome rules and retry scheduling.

/// Default total time budget before an event is moved to the DLQ (24 hours).
pub const DEFAULT_MAX_TOTAL_MS: i64 = 24 * 60 * 60 * 1000;

/// Why a delivery attempt did not succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryFailure {
    /// The receiver answered with an HTTP status.
    Status(u16),
    /// The request timed out.
    Timeout,
    /// The connection could not be established or was dropped.
    Connection,
}

/// What to do after a delivery attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryOutcome {
    /// The receiver accepted the event (2xx, or 409 meaning already delivered).
    Delivered,
    /// Try again later.
    Retry,
    /// Permanent failure; move to the DLQ.
    Dead,
}

impl DeliveryOutcome {
    /// Stable lowercase identifier used in delivery logs and metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            DeliveryOutcome::Delivered => "delivered",
            DeliveryOutcome::Retry => "retry",
            DeliveryOutcome::Dead => "dead",
        }
    }
}

/// Classify an HTTP status from the receiver.
///
/// Retries: 5xx, 408, 429. The receiver contract says a duplicate may answer
/// 2xx or 409, so 409 counts as delivered. Every other 4xx (and anything else)
/// is permanent.
#[must_use]
pub fn classify_status(status: u16) -> DeliveryOutcome {
    match status {
        200..=299 | 409 => DeliveryOutcome::Delivered,
        408 | 429 | 500..=599 => DeliveryOutcome::Retry,
        _ => DeliveryOutcome::Dead,
    }
}

/// Classify a non-success transport failure.
#[must_use]
pub fn classify_failure(failure: DeliveryFailure) -> DeliveryOutcome {
    match failure {
        DeliveryFailure::Timeout | DeliveryFailure::Connection => DeliveryOutcome::Retry,
        DeliveryFailure::Status(status) => classify_status(status),
    }
}

/// Exponential backoff with jitter, capped by both a per-attempt ceiling and a
/// total time budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub base_delay_ms: i64,
    pub max_delay_ms: i64,
    pub max_total_ms: i64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            base_delay_ms: 1_000,
            max_delay_ms: 15 * 60 * 1000,
            max_total_ms: DEFAULT_MAX_TOTAL_MS,
        }
    }
}

impl RetryPolicy {
    /// Delay before the next attempt.
    ///
    /// `attempt` is the number of attempts already made (1 after the first
    /// failure). `jitter` is a value in `[0, 1]`; the delay lands in the upper
    /// half of the exponential window, which keeps the sequence monotonic while
    /// still spreading retries out.
    #[must_use]
    pub fn delay_ms(self, attempt: u32, jitter: f64) -> i64 {
        let exponent = attempt.saturating_sub(1).min(30);
        let raw = self
            .base_delay_ms
            .saturating_mul(1_i64 << exponent)
            .min(self.max_delay_ms);
        let half = raw / 2;
        let jitter = jitter.clamp(0.0, 1.0);
        half + ((half as f64) * jitter) as i64
    }

    /// Schedule the next attempt, or give up if the budget is exhausted.
    #[must_use]
    pub fn schedule(
        self,
        now_ms: i64,
        attempt: u32,
        deliver_by_ms: i64,
        jitter: f64,
    ) -> RetrySchedule {
        let next = now_ms.saturating_add(self.delay_ms(attempt, jitter));
        if next >= deliver_by_ms {
            RetrySchedule::Exhausted
        } else {
            RetrySchedule::RetryAt(next)
        }
    }
}

/// Result of scheduling a retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetrySchedule {
    RetryAt(i64),
    Exhausted,
}

/// Parse a `Retry-After` delta-seconds value into milliseconds.
///
/// HTTP-date values are not handled here; callers fall back to the backoff
/// schedule when this returns `None`.
#[must_use]
pub fn parse_retry_after_seconds(value: &str) -> Option<i64> {
    value
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|seconds| *seconds >= 0)
        .map(|seconds| seconds.saturating_mul(1_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_responses() {
        assert_eq!(classify_status(200), DeliveryOutcome::Delivered);
        assert_eq!(classify_status(204), DeliveryOutcome::Delivered);
        assert_eq!(classify_status(409), DeliveryOutcome::Delivered);
        assert_eq!(classify_status(408), DeliveryOutcome::Retry);
        assert_eq!(classify_status(429), DeliveryOutcome::Retry);
        assert_eq!(classify_status(500), DeliveryOutcome::Retry);
        assert_eq!(classify_status(503), DeliveryOutcome::Retry);
        assert_eq!(classify_status(400), DeliveryOutcome::Dead);
        assert_eq!(classify_status(404), DeliveryOutcome::Dead);
        assert_eq!(classify_status(301), DeliveryOutcome::Dead);
    }

    #[test]
    fn classifies_transport_failures() {
        assert_eq!(
            classify_failure(DeliveryFailure::Timeout),
            DeliveryOutcome::Retry
        );
        assert_eq!(
            classify_failure(DeliveryFailure::Connection),
            DeliveryOutcome::Retry
        );
        assert_eq!(
            classify_failure(DeliveryFailure::Status(500)),
            DeliveryOutcome::Retry
        );
        assert_eq!(
            classify_failure(DeliveryFailure::Status(422)),
            DeliveryOutcome::Dead
        );
    }

    #[test]
    fn backoff_grows_and_caps() {
        let policy = RetryPolicy::default();
        assert_eq!(policy.delay_ms(1, 0.0), 500);
        assert_eq!(policy.delay_ms(1, 1.0), 1_000);
        assert_eq!(policy.delay_ms(2, 0.0), 1_000);
        assert_eq!(policy.delay_ms(3, 0.0), 2_000);
        assert_eq!(policy.delay_ms(40, 0.0), policy.max_delay_ms / 2);
        assert_eq!(policy.delay_ms(40, 1.0), policy.max_delay_ms);
    }

    #[test]
    fn schedules_until_deadline() {
        let policy = RetryPolicy::default();
        assert_eq!(
            policy.schedule(0, 1, 10_000, 0.0),
            RetrySchedule::RetryAt(500)
        );
        assert_eq!(
            policy.schedule(9_900, 1, 10_000, 0.0),
            RetrySchedule::Exhausted
        );
    }

    #[test]
    fn parses_retry_after_delta_seconds() {
        assert_eq!(parse_retry_after_seconds("120"), Some(120_000));
        assert_eq!(parse_retry_after_seconds(" 0 "), Some(0));
        assert_eq!(parse_retry_after_seconds("-1"), None);
        assert_eq!(
            parse_retry_after_seconds("Wed, 21 Oct 2015 07:28:00 GMT"),
            None
        );
    }
}
