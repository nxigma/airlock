//! Admin API authentication.
//!
//! Until OIDC lands, each admin gets a bearer token from configuration, keyed
//! by the actor name recorded in the replay audit:
//!
//! ```text
//! Admin__Tokens__alice=<random, at least 32 characters>
//! ```
//!
//! The actor is derived from the token that matched, never from a header the
//! caller controls. With no tokens configured the admin API is disabled.

use std::sync::Arc;

use domain::sha256_hex;
use rustnx::hosting::Configuration;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Shortest accepted token, so a guessable value cannot be configured.
pub const MIN_TOKEN_LEN: usize = 32;

/// Configured admin tokens, stored only as SHA-256 digests.
#[derive(Clone, Default)]
pub struct AdminTokens {
    entries: Arc<Vec<(String, String)>>,
}

/// Why a request was not authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// No tokens are configured; the admin API is off.
    Disabled,
    /// The `Authorization` header is missing, malformed or wrong.
    Unauthorized,
}

impl AdminTokens {
    /// Read `Admin:Tokens`. A missing or empty section disables the admin API.
    pub fn from_config(config: &Configuration) -> Result<Self, BoxError> {
        let section = config.get_section("Admin:Tokens");
        let mut entries = Vec::new();

        for child in section.get_children() {
            let actor = child
                .path()
                .rsplit(':')
                .next()
                .unwrap_or_default()
                .trim()
                .to_owned();
            if actor.is_empty() || actor.chars().all(|ch| ch.is_ascii_digit()) {
                return Err(format!(
                    "Admin:Tokens must be keyed by actor name, not a list (found {})",
                    child.path()
                )
                .into());
            }

            let token = child.value().as_str().unwrap_or_default().trim().to_owned();
            if token.len() < MIN_TOKEN_LEN {
                return Err(format!(
                    "Admin:Tokens:{actor} must be at least {MIN_TOKEN_LEN} characters"
                )
                .into());
            }

            entries.push((actor, sha256_hex(token.as_bytes())));
        }

        Ok(Self {
            entries: Arc::new(entries),
        })
    }

    /// Whether `actor` still has a configured token.
    #[must_use]
    pub fn has_actor(&self, actor: &str) -> bool {
        self.entries.iter().any(|(name, _)| name == actor)
    }

    /// Whether any token is configured.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        !self.entries.is_empty()
    }

    /// Resolve the actor for an `Authorization: Bearer <token>` header value.
    ///
    /// Every configured token is compared, in constant time, so the response
    /// time does not reveal which (or whether a) token matched.
    pub fn authenticate(&self, authorization: Option<&str>) -> Result<&str, AuthError> {
        if !self.is_enabled() {
            return Err(AuthError::Disabled);
        }

        let token = authorization
            .map(str::trim)
            .and_then(|value| {
                let (scheme, token) = value.split_once(' ')?;
                scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
            })
            .ok_or(AuthError::Unauthorized)?;
        self.authenticate_token(token)
    }

    /// Resolve the actor for a bare token, e.g. one typed into the UI login.
    pub fn authenticate_token(&self, token: &str) -> Result<&str, AuthError> {
        if !self.is_enabled() {
            return Err(AuthError::Disabled);
        }
        let token = token.trim();
        if token.is_empty() {
            return Err(AuthError::Unauthorized);
        }
        let presented = sha256_hex(token.as_bytes());

        let mut matched = None;
        for (actor, digest) in self.entries.iter() {
            if constant_time_eq(presented.as_bytes(), digest.as_bytes()) && matched.is_none() {
                matched = Some(actor.as_str());
            }
        }
        matched.ok_or(AuthError::Unauthorized)
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let diff = left
        .iter()
        .zip(right)
        .fold(0_u8, |acc, (a, b)| acc | (a ^ b));
    std::hint::black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use rustnx::hosting::MemoryConfigurationProvider;
    use serde_json::json;

    use super::*;

    const ALICE: &str = "alice-token-0123456789abcdef0123456789";
    const BOB: &str = "bob-token-0123456789abcdef0123456789xx";

    fn tokens(config: serde_json::Value) -> Result<AdminTokens, BoxError> {
        let configuration = Configuration::new();
        configuration.add_provider(MemoryConfigurationProvider::new(config))?;
        AdminTokens::from_config(&configuration)
    }

    #[test]
    fn resolves_actor_from_bearer_token() {
        let tokens =
            tokens(json!({ "Admin": { "Tokens": { "alice": ALICE, "bob": BOB } } })).unwrap();

        assert_eq!(
            tokens.authenticate(Some(&format!("Bearer {ALICE}"))),
            Ok("alice")
        );
        assert_eq!(
            tokens.authenticate(Some(&format!("bearer {BOB}"))),
            Ok("bob")
        );
    }

    #[test]
    fn rejects_missing_malformed_or_wrong_tokens() {
        let tokens = tokens(json!({ "Admin": { "Tokens": { "alice": ALICE } } })).unwrap();

        for header in [
            None,
            Some(""),
            Some("Bearer"),
            Some("Bearer "),
            Some(ALICE),
            Some("Basic YWxpY2U6eA=="),
            Some("Bearer wrong-token-0123456789abcdef0123456789"),
        ] {
            assert_eq!(
                tokens.authenticate(header),
                Err(AuthError::Unauthorized),
                "{header:?}"
            );
        }
    }

    #[test]
    fn disabled_without_tokens() {
        let tokens = tokens(json!({})).unwrap();
        assert!(!tokens.is_enabled());
        assert_eq!(
            tokens.authenticate(Some(&format!("Bearer {ALICE}"))),
            Err(AuthError::Disabled)
        );
    }

    #[test]
    fn rejects_short_tokens_and_list_form() {
        assert!(tokens(json!({ "Admin": { "Tokens": { "alice": "short" } } })).is_err());
        assert!(tokens(json!({ "Admin": { "Tokens": [ALICE] } })).is_err());
    }
}
