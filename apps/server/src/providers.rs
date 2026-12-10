//! Config-driven provider registry.
//!
//! Each provider is one section under `Providers` in configuration, keyed by
//! its name. Adding a provider means adding a section — no code changes. The
//! registry turns each section into a [`ProviderVerifier`] and resolves it from
//! the `{provider}` path segment on ingress.

use std::collections::HashMap;
use std::sync::Arc;

use domain::Provider;
use rustnx::hosting::{Configuration, ConfigurationSection};
use signing::{
    ProviderVerifier, SignatureAlgorithm, SignatureEncoding, SignatureSpec, TimestampUnit,
};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// One configured provider and its ingress verifier.
#[derive(Clone)]
pub struct ProviderEntry {
    pub provider: Provider,
    pub verifier: ProviderVerifier,
}

/// All configured providers, resolved by name.
#[derive(Clone)]
pub struct ProviderRegistry {
    entries: Arc<HashMap<String, ProviderEntry>>,
}

impl ProviderRegistry {
    /// Build the registry from the `Providers` configuration section.
    pub fn from_config(config: &Configuration) -> Result<Self, BoxError> {
        let section = config.get_section("Providers");
        if !section.exists() {
            return Err("missing Providers configuration section".into());
        }

        let mut entries = HashMap::new();
        for child in section.get_children() {
            let raw_name = child
                .path()
                .rsplit(':')
                .next()
                .unwrap_or_default()
                .to_owned();

            if raw_name.is_empty() || raw_name.chars().all(|ch| ch.is_ascii_digit()) {
                return Err(format!(
                    "Providers must be keyed by provider name, not a list (found {})",
                    child.path()
                )
                .into());
            }

            let provider = Provider::new(&raw_name)
                .map_err(|error| format!("Providers:{raw_name}: {error}"))?;
            let key = provider.as_str().to_owned();
            let verifier = ProviderVerifier::new(key.clone(), parse_spec(&child)?)
                .map_err(|error| format!("Providers:{raw_name}: {error}"))?;

            if entries
                .insert(key.clone(), ProviderEntry { provider, verifier })
                .is_some()
            {
                return Err(format!("duplicate provider: {key}").into());
            }
        }

        if entries.is_empty() {
            return Err("Providers section is empty".into());
        }

        Ok(Self {
            entries: Arc::new(entries),
        })
    }

    /// Resolve a provider by name, case-insensitively.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&ProviderEntry> {
        self.entries.get(&name.to_ascii_lowercase())
    }
}

fn parse_spec(section: &ConfigurationSection) -> Result<SignatureSpec, BoxError> {
    let path = section.path();
    let required = |key: &str| -> Result<String, BoxError> {
        section
            .get_string(key)
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| format!("{path}: missing {key}").into())
    };

    let signed_content = section
        .get_string("SignedContent")
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "{body}".to_owned());

    let mut spec = SignatureSpec::new(
        required("Secret")?.into_bytes(),
        required("SignatureHeader")?,
        signed_content,
    );

    if let Some(header) = section
        .get_string("TimestampHeader")
        .filter(|value| !value.trim().is_empty())
    {
        let unit = match section
            .get_string("TimestampUnit")
            .unwrap_or_else(|| "milliseconds".to_owned())
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "seconds" | "second" | "s" => TimestampUnit::Seconds,
            "milliseconds" | "millisecond" | "ms" => TimestampUnit::Milliseconds,
            other => return Err(format!("{path}: unsupported TimestampUnit {other:?}").into()),
        };
        spec = spec.with_timestamp_header(header, unit);
    }

    if let Some(url) = section
        .get_string("PublicUrl")
        .filter(|value| !value.trim().is_empty())
    {
        spec = spec.with_public_url(url);
    }

    if let Some(encoding) = section.get_string("Encoding") {
        spec = spec.with_encoding(match encoding.trim().to_ascii_lowercase().as_str() {
            "hex" => SignatureEncoding::Hex,
            "base64" | "b64" => SignatureEncoding::Base64,
            other => return Err(format!("{path}: unsupported Encoding {other:?}").into()),
        });
    }

    if let Some(algorithm) = section.get_string("Algorithm") {
        spec = spec.with_algorithm(match algorithm.trim().to_ascii_lowercase().as_str() {
            "sha256" | "sha-256" => SignatureAlgorithm::Sha256,
            "sha512" | "sha-512" => SignatureAlgorithm::Sha512,
            other => return Err(format!("{path}: unsupported Algorithm {other:?}").into()),
        });
    }

    if let Some(raw) = section.get_string("MaxAgeSecs") {
        let secs: i64 = raw
            .trim()
            .parse()
            .map_err(|_| format!("{path}: MaxAgeSecs must be an integer"))?;
        spec = spec.with_max_age_ms(if secs < 0 {
            None
        } else {
            Some(secs.saturating_mul(1_000))
        });
    }

    Ok(spec)
}

#[cfg(test)]
mod tests {
    use rustnx::hosting::{Configuration, MemoryConfigurationProvider};
    use serde_json::json;

    use super::*;

    fn registry(config: serde_json::Value) -> Result<ProviderRegistry, BoxError> {
        let configuration = Configuration::new();
        configuration.add_provider(MemoryConfigurationProvider::new(config))?;
        ProviderRegistry::from_config(&configuration)
    }

    #[test]
    fn builds_mengantar_and_shopee_from_config() {
        let registry = registry(json!({
            "Providers": {
                "mengantar": {
                    "Secret": "s1",
                    "SignatureHeader": "x-signature",
                    "TimestampHeader": "x-timestamp",
                    "SignedContent": "{timestamp}.{body}"
                },
                "shopee": {
                    "Secret": "s2",
                    "SignatureHeader": "authorization",
                    "SignedContent": "{public_url}|{body}",
                    "PublicUrl": "https://relay.example.com/webhooks/shopee"
                }
            }
        }))
        .unwrap();

        assert!(registry.get("MENGANTAR").is_some());
        assert!(registry.get("shopee").is_some());
        assert!(registry.get("unknown").is_none());
    }

    #[test]
    fn adds_a_new_provider_without_code_changes() {
        let registry = registry(json!({
            "Providers": {
                "acme": {
                    "Secret": "topsecret",
                    "SignatureHeader": "x-acme-signature"
                }
            }
        }))
        .unwrap();

        let entry = registry.get("acme").unwrap();
        assert_eq!(entry.provider.as_str(), "acme");
        assert_eq!(entry.verifier.signature_header(), "x-acme-signature");
        assert!(entry.verifier.timestamp_header().is_none());
    }

    #[test]
    fn rejects_invalid_provider_configuration() {
        let missing_secret = registry(json!({
            "Providers": { "acme": { "SignatureHeader": "x-signature" } }
        }));
        assert!(missing_secret.is_err());

        let unknown_placeholder = registry(json!({
            "Providers": {
                "acme": { "Secret": "s", "SignatureHeader": "h", "SignedContent": "{nope}" }
            }
        }));
        assert!(unknown_placeholder.is_err());

        let list_form = registry(json!({
            "Providers": [{ "Secret": "s", "SignatureHeader": "h" }]
        }));
        assert!(list_form.is_err());
    }
}
