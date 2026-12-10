use std::fmt;
use std::str::FromStr;

use thiserror::Error;

/// Name of a webhook provider we accept events from.
///
/// Providers are not hardcoded: any lowercase name made of ASCII letters,
/// digits, `-` and `_` is valid, so a new provider can be added from
/// configuration alone. The stable lowercase value is used in the database,
/// metrics, and the ingress route (`/webhooks/{provider}`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Provider(String);

impl Provider {
    /// Longest accepted provider name.
    pub const MAX_LEN: usize = 64;

    /// Build a provider from a raw name, normalizing it to lowercase.
    ///
    /// Names are trimmed, lowercased, and limited to ASCII letters, digits,
    /// `-` and `_`. Empty names and names with other characters are rejected so
    /// they stay safe as route segments and metric labels.
    pub fn new(value: impl AsRef<str>) -> Result<Self, ParseProviderError> {
        let raw = value.as_ref().trim();
        let normalized = raw.to_ascii_lowercase();
        let valid = !normalized.is_empty()
            && normalized.len() <= Self::MAX_LEN
            && normalized.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
            });

        if valid {
            Ok(Self(normalized))
        } else {
            Err(ParseProviderError(raw.to_owned()))
        }
    }

    /// Borrow the stable lowercase identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Provider {
    type Err = ParseProviderError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

/// Returned when a provider name is empty or contains unsupported characters.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("invalid provider name: {0}")]
pub struct ParseProviderError(pub String);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_case_and_whitespace() {
        assert_eq!(Provider::new(" Shopee ").unwrap().as_str(), "shopee");
        assert_eq!("MOOTA".parse::<Provider>().unwrap().as_str(), "moota");
    }

    #[test]
    fn accepts_any_valid_name() {
        for name in ["mengantar", "shopee", "midtrans", "acme_pay-2"] {
            assert_eq!(Provider::new(name).unwrap().as_str(), name);
        }
    }

    #[test]
    fn round_trips_through_str() {
        let provider = Provider::new("acme").unwrap();
        assert_eq!(provider.as_str().parse::<Provider>().unwrap(), provider);
    }

    #[test]
    fn rejects_empty_and_unsupported_names() {
        for name in ["", "   ", "a/b", "has space", "dot.name", "emoji🚀"] {
            assert!(
                Provider::new(name).is_err(),
                "expected {name:?} to be rejected"
            );
        }
    }
}
