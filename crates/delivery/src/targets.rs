//! Where each provider's events are delivered.

use std::collections::HashMap;

use thiserror::Error;

/// Delivery URL per provider, with an optional default for providers that do
/// not set their own.
#[derive(Debug, Clone, Default)]
pub struct DeliveryTargets {
    default: Option<String>,
    per_provider: HashMap<String, String>,
}

/// A delivery URL that cannot be used.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("invalid delivery URL {url:?}: {reason}")]
pub struct InvalidTarget {
    pub url: String,
    pub reason: String,
}

impl DeliveryTargets {
    /// Targets with `default` for every provider without its own URL.
    pub fn new(default: Option<String>) -> Result<Self, InvalidTarget> {
        Ok(Self {
            default: default.map(validate).transpose()?,
            per_provider: HashMap::new(),
        })
    }

    /// Deliver `provider`'s events to `url` instead of the default.
    pub fn with_provider(
        mut self,
        provider: impl Into<String>,
        url: impl Into<String>,
    ) -> Result<Self, InvalidTarget> {
        self.per_provider
            .insert(provider.into().to_ascii_lowercase(), validate(url.into())?);
        Ok(self)
    }

    /// The URL for `provider`, or `None` when it has none and there is no
    /// default.
    #[must_use]
    pub fn resolve(&self, provider: &str) -> Option<&str> {
        self.per_provider
            .get(&provider.to_ascii_lowercase())
            .or(self.default.as_ref())
            .map(String::as_str)
    }
}

fn validate(url: String) -> Result<String, InvalidTarget> {
    let url = url.trim().to_owned();
    let invalid = |reason: &str| InvalidTarget {
        url: url.clone(),
        reason: reason.to_owned(),
    };
    let parsed: http::Uri = url
        .parse()
        .map_err(|error: http::uri::InvalidUri| invalid(&error.to_string()))?;
    if !matches!(parsed.scheme_str(), Some("http" | "https")) {
        return Err(invalid("scheme must be http or https"));
    }
    if parsed.host().is_none_or(str::is_empty) {
        return Err(invalid("missing host"));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_url_overrides_the_default() {
        let targets = DeliveryTargets::new(Some("http://erp/default".into()))
            .unwrap()
            .with_provider("shopee", "http://erp/marketplace/shopee")
            .unwrap();

        assert_eq!(
            targets.resolve("shopee"),
            Some("http://erp/marketplace/shopee")
        );
        assert_eq!(
            targets.resolve("SHOPEE"),
            Some("http://erp/marketplace/shopee")
        );
        assert_eq!(targets.resolve("mengantar"), Some("http://erp/default"));
    }

    #[test]
    fn unresolved_without_a_default() {
        let targets = DeliveryTargets::new(None)
            .unwrap()
            .with_provider(
                "mengantar",
                "https://erp.internal/api/v1/webhooks/mengantar",
            )
            .unwrap();

        assert!(targets.resolve("mengantar").is_some());
        assert_eq!(targets.resolve("shopee"), None);
    }

    #[test]
    fn rejects_unusable_urls() {
        for bad in ["", "not a url", "ftp://erp/x", "http://"] {
            assert!(DeliveryTargets::new(Some(bad.into())).is_err(), "{bad}");
        }
    }
}
