//! How long settled events are kept.
//!
//! Events carry personal data (buyer addresses, names), so delivered events are
//! deleted after `Relay:Retention:DeliveredDays` (default 30) and DLQ events
//! after `Relay:Retention:DeadDays` (default 90), counted from when they
//! settled. `0` keeps that status forever. Events still awaiting delivery are
//! never deleted.

use rustnx::hosting::Configuration;

const DAY_MS: i64 = 24 * 60 * 60 * 1_000;
/// Upper bound on a setting, to catch a value typed in the wrong unit.
const MAX_DAYS: i64 = 3_650;

pub const DEFAULT_DELIVERED_DAYS: i64 = 30;
pub const DEFAULT_DEAD_DAYS: i64 = 90;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Days a delivered event is kept; `None` keeps it forever.
    pub delivered_days: Option<i64>,
    /// Days a DLQ event is kept; `None` keeps it forever.
    pub dead_days: Option<i64>,
}

impl RetentionPolicy {
    pub fn from_config(config: &Configuration) -> Result<Self, String> {
        Ok(Self {
            delivered_days: days(
                config,
                "Relay:Retention:DeliveredDays",
                DEFAULT_DELIVERED_DAYS,
            )?,
            dead_days: days(config, "Relay:Retention:DeadDays", DEFAULT_DEAD_DAYS)?,
        })
    }

    /// Cutoffs for [`storage::Storage::purge_settled`]: events settled before
    /// these times are deleted.
    #[must_use]
    pub fn cutoffs(self, now_ms: i64) -> (Option<i64>, Option<i64>) {
        let cutoff = |days: Option<i64>| days.map(|days| now_ms.saturating_sub(days * DAY_MS));
        (cutoff(self.delivered_days), cutoff(self.dead_days))
    }

    /// Whether anything is ever deleted.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        self.delivered_days.is_some() || self.dead_days.is_some()
    }
}

fn days(config: &Configuration, key: &str, default: i64) -> Result<Option<i64>, String> {
    let days = match config.get_string(key) {
        Some(value) if !value.trim().is_empty() => value
            .trim()
            .parse::<i64>()
            .map_err(|_| format!("{key} must be a whole number of days, got {value:?}"))?,
        _ => default,
    };
    match days {
        0 => Ok(None),
        1..=MAX_DAYS => Ok(Some(days)),
        _ => Err(format!(
            "{key} must be between 0 (keep forever) and {MAX_DAYS} days, got {days}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustnx::hosting::MemoryConfigurationProvider;
    use serde_json::json;

    fn policy(config: serde_json::Value) -> Result<RetentionPolicy, String> {
        let configuration = Configuration::new();
        configuration
            .add_provider(MemoryConfigurationProvider::new(config))
            .unwrap();
        RetentionPolicy::from_config(&configuration)
    }

    #[test]
    fn defaults_to_30_and_90_days() {
        let policy = policy(json!({})).unwrap();
        assert_eq!(policy.delivered_days, Some(30));
        assert_eq!(policy.dead_days, Some(90));
        assert_eq!(
            policy.cutoffs(100 * DAY_MS),
            (Some(70 * DAY_MS), Some(10 * DAY_MS))
        );
    }

    #[test]
    fn zero_keeps_forever() {
        let policy = policy(json!({
            "Relay": { "Retention": { "DeliveredDays": "7", "DeadDays": "0" } }
        }))
        .unwrap();
        assert_eq!(policy.delivered_days, Some(7));
        assert_eq!(policy.dead_days, None);
        assert!(policy.is_enabled());
        assert_eq!(policy.cutoffs(10 * DAY_MS).1, None);

        let off = super::RetentionPolicy {
            delivered_days: None,
            dead_days: None,
        };
        assert!(!off.is_enabled());
    }

    #[test]
    fn reads_json_numbers() {
        let policy = policy(json!({
            "Relay": { "Retention": { "DeliveredDays": 14, "DeadDays": 0 } }
        }))
        .unwrap();
        assert_eq!(policy.delivered_days, Some(14));
        assert_eq!(policy.dead_days, None);
    }

    #[test]
    fn rejects_bad_values() {
        for bad in ["-1", "abc", "1.5", "3651"] {
            let error =
                policy(json!({ "Relay": { "Retention": { "DeadDays": bad } } })).unwrap_err();
            assert!(error.contains("Relay:Retention:DeadDays"), "{error}");
        }
    }
}
