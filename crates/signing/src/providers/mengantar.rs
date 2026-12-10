//! Mengantar webhook signature verification.
//!
//! Mengantar signs `{x-timestamp}.{raw_body}` with HMAC-SHA256 and sends the
//! digest as lowercase hex in `x-signature`. `x-timestamp` is Unix time in
//! milliseconds. The signature must be computed over the raw body, before any
//! JSON parsing.
//!
//! Sandbox deliveries add `x-environment: sandbox`; production deliveries omit
//! that header. The header is not part of the signature.

use std::fmt;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use thiserror::Error;

use crate::hex;
use crate::time::unix_now_ms;

/// Header carrying the signature, as lowercase hex.
pub const SIGNATURE_HEADER: &str = "x-signature";
/// Header carrying the send time, in Unix milliseconds.
pub const TIMESTAMP_HEADER: &str = "x-timestamp";
/// Header present only on sandbox deliveries.
pub const ENVIRONMENT_HEADER: &str = "x-environment";
/// Default allowed clock skew, in milliseconds (5 minutes).
pub const DEFAULT_MAX_AGE_MS: i64 = 5 * 60 * 1000;

type HmacSha256 = Hmac<Sha256>;

/// Which Mengantar environment delivered the webhook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    /// A real delivery; `x-environment` is absent.
    Production,
    /// A sandbox delivery; `x-environment: sandbox`.
    Sandbox,
}

impl Environment {
    /// Read the environment from the `x-environment` header, if present.
    ///
    /// Anything other than `sandbox` (case-insensitive) is treated as
    /// production, matching Mengantar's "no header in production" behavior.
    #[must_use]
    pub fn from_header(value: Option<&str>) -> Self {
        match value {
            Some(value) if value.eq_ignore_ascii_case("sandbox") => Self::Sandbox,
            _ => Self::Production,
        }
    }
}

/// Errors produced while verifying a Mengantar webhook.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MengantarError {
    /// `x-timestamp` was not a Unix milliseconds value.
    #[error("invalid {TIMESTAMP_HEADER} header")]
    InvalidTimestamp,
    /// The timestamp is outside the configured tolerance.
    #[error("timestamp is outside the allowed tolerance")]
    StaleTimestamp,
    /// `x-signature` was not valid hex.
    #[error("invalid {SIGNATURE_HEADER} header")]
    InvalidSignature,
    /// The signature did not match the raw body.
    #[error("signature does not match")]
    SignatureMismatch,
}

/// Verifies webhooks signed by Mengantar.
#[derive(Clone)]
pub struct MengantarVerifier {
    secret: Vec<u8>,
    max_age_ms: i64,
}

impl fmt::Debug for MengantarVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MengantarVerifier")
            .field("secret", &"<redacted>")
            .field("max_age_ms", &self.max_age_ms)
            .finish_non_exhaustive()
    }
}

impl MengantarVerifier {
    /// Build a verifier from the account's Webhook Secret.
    pub fn new(secret: impl Into<Vec<u8>>) -> Self {
        Self {
            secret: secret.into(),
            max_age_ms: DEFAULT_MAX_AGE_MS,
        }
    }

    /// Override the allowed clock skew.
    #[must_use]
    pub fn with_max_age_ms(mut self, max_age_ms: i64) -> Self {
        self.max_age_ms = max_age_ms;
        self
    }

    /// Verify a delivery against the current time.
    pub fn verify(
        &self,
        timestamp_ms: &str,
        signature_hex: &str,
        raw_body: &[u8],
    ) -> Result<(), MengantarError> {
        self.verify_at(timestamp_ms, signature_hex, raw_body, unix_now_ms())
    }

    /// Verify a delivery against an explicit `now`, in Unix milliseconds.
    ///
    /// The timestamp is parsed for the age check but used verbatim in the
    /// signed content, exactly as Mengantar sent it.
    pub fn verify_at(
        &self,
        timestamp_ms: &str,
        signature_hex: &str,
        raw_body: &[u8],
        now_ms: i64,
    ) -> Result<(), MengantarError> {
        let parsed = timestamp_ms
            .parse::<i64>()
            .map_err(|_| MengantarError::InvalidTimestamp)?;

        let max_age_ms = u64::try_from(self.max_age_ms).unwrap_or(0);
        if now_ms.abs_diff(parsed) > max_age_ms {
            return Err(MengantarError::StaleTimestamp);
        }

        let received = hex::decode(signature_hex).ok_or(MengantarError::InvalidSignature)?;

        let mut mac =
            HmacSha256::new_from_slice(&self.secret).expect("HMAC accepts keys of any length");
        mac.update(timestamp_ms.as_bytes());
        mac.update(b".");
        mac.update(raw_body);

        mac.verify_slice(&received)
            .map_err(|_| MengantarError::SignatureMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTOR_SECRET: &[u8] = b"testsecret";
    const VECTOR_TIMESTAMP: &str = "1787548800000";
    const VECTOR_BODY: &[u8] = br#"{"cnote_no":"JNE1234567890","order_id":"ORD-000123","courier":"JNE","status_category":"DELIVERED"}"#;
    const VECTOR_SIGNATURE: &str =
        "05826dec707ea7164801d952cb7eaf7ce9adc0c8aa0b93366480434164a1a111";

    fn verifier() -> MengantarVerifier {
        MengantarVerifier::new(VECTOR_SECRET)
    }

    #[test]
    fn matches_official_test_vector() {
        verifier()
            .verify_at(
                VECTOR_TIMESTAMP,
                VECTOR_SIGNATURE,
                VECTOR_BODY,
                VECTOR_TIMESTAMP.parse().unwrap(),
            )
            .unwrap();
    }

    #[test]
    fn accepts_uppercase_hex_signature() {
        verifier()
            .verify_at(
                VECTOR_TIMESTAMP,
                &VECTOR_SIGNATURE.to_uppercase(),
                VECTOR_BODY,
                VECTOR_TIMESTAMP.parse().unwrap(),
            )
            .unwrap();
    }

    #[test]
    fn rejects_tampered_body() {
        let err = verifier()
            .verify_at(
                VECTOR_TIMESTAMP,
                VECTOR_SIGNATURE,
                br#"{"status_category":"CANCELED"}"#,
                VECTOR_TIMESTAMP.parse().unwrap(),
            )
            .unwrap_err();
        assert_eq!(err, MengantarError::SignatureMismatch);
    }

    #[test]
    fn rejects_stale_timestamp() {
        let now = VECTOR_TIMESTAMP.parse::<i64>().unwrap() + DEFAULT_MAX_AGE_MS + 1;
        let err = verifier()
            .verify_at(VECTOR_TIMESTAMP, VECTOR_SIGNATURE, VECTOR_BODY, now)
            .unwrap_err();
        assert_eq!(err, MengantarError::StaleTimestamp);
    }

    #[test]
    fn rejects_unparseable_timestamp() {
        let err = verifier()
            .verify_at("not-a-timestamp", VECTOR_SIGNATURE, VECTOR_BODY, 0)
            .unwrap_err();
        assert_eq!(err, MengantarError::InvalidTimestamp);
    }

    #[test]
    fn extreme_timestamp_does_not_overflow() {
        let err = verifier()
            .verify_at(
                &i64::MIN.to_string(),
                VECTOR_SIGNATURE,
                VECTOR_BODY,
                i64::MAX,
            )
            .unwrap_err();
        assert_eq!(err, MengantarError::StaleTimestamp);
    }

    #[test]
    fn rejects_non_hex_signature() {
        let err = verifier()
            .verify_at(
                VECTOR_TIMESTAMP,
                "zzzz",
                VECTOR_BODY,
                VECTOR_TIMESTAMP.parse().unwrap(),
            )
            .unwrap_err();
        assert_eq!(err, MengantarError::InvalidSignature);
    }

    #[test]
    fn parses_environment_header() {
        assert_eq!(Environment::from_header(None), Environment::Production);
        assert_eq!(
            Environment::from_header(Some("sandbox")),
            Environment::Sandbox
        );
        assert_eq!(
            Environment::from_header(Some("SANDBOX")),
            Environment::Sandbox
        );
        assert_eq!(
            Environment::from_header(Some("production")),
            Environment::Production
        );
    }
}
