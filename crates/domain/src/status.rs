use std::str::FromStr;

use thiserror::Error;

/// Lifecycle of a stored webhook event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventStatus {
    /// Accepted and waiting for its first delivery.
    Pending,
    /// The worker is delivering it right now.
    Delivering,
    /// A delivery failed and the event is waiting for a retry.
    Retrying,
    /// The downstream receiver accepted it.
    Delivered,
    /// Permanently failed; it lives in the DLQ.
    Dead,
}

impl EventStatus {
    /// Stable uppercase identifier used in the database.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            EventStatus::Pending => "PENDING",
            EventStatus::Delivering => "DELIVERING",
            EventStatus::Retrying => "RETRYING",
            EventStatus::Delivered => "DELIVERED",
            EventStatus::Dead => "DEAD",
        }
    }

    /// Whether the event will never be retried automatically again.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, EventStatus::Delivered | EventStatus::Dead)
    }
}

impl FromStr for EventStatus {
    type Err = ParseStatusError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_uppercase().as_str() {
            "PENDING" => Ok(EventStatus::Pending),
            "DELIVERING" => Ok(EventStatus::Delivering),
            "RETRYING" => Ok(EventStatus::Retrying),
            "DELIVERED" => Ok(EventStatus::Delivered),
            "DEAD" => Ok(EventStatus::Dead),
            other => Err(ParseStatusError(other.to_owned())),
        }
    }
}

/// Returned when a status string is not recognized.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("unknown event status: {0}")]
pub struct ParseStatusError(pub String);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_str() {
        for status in [
            EventStatus::Pending,
            EventStatus::Delivering,
            EventStatus::Retrying,
            EventStatus::Delivered,
            EventStatus::Dead,
        ] {
            assert_eq!(status.as_str().parse::<EventStatus>().unwrap(), status);
        }
    }

    #[test]
    fn marks_only_delivered_and_dead_terminal() {
        assert!(!EventStatus::Pending.is_terminal());
        assert!(!EventStatus::Delivering.is_terminal());
        assert!(!EventStatus::Retrying.is_terminal());
        assert!(EventStatus::Delivered.is_terminal());
        assert!(EventStatus::Dead.is_terminal());
    }

    #[test]
    fn rejects_unknown_status() {
        assert_eq!(
            "SENT".parse::<EventStatus>(),
            Err(ParseStatusError("SENT".to_owned()))
        );
    }
}
