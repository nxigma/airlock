//! Standard Webhooks signing and verification.
//!
//! Wire format:
//!
//! ```text
//! webhook-id:        <event_id>
//! webhook-timestamp: <unix_seconds>
//! webhook-signature: v1,<base64(HMAC_SHA256(key, "{id}.{timestamp}.{body}"))>
//! ```
//!
//! The secret is a base64-encoded key, optionally prefixed with `whsec_`.
//! Several signatures may be space-separated in `webhook-signature`, which is
//! how the spec supports secret rotation: the verifier accepts the event if any
//! signature matches any configured key.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use thiserror::Error;

use crate::time::unix_now_secs;

/// Header carrying the event id.
pub const ID_HEADER: &str = "webhook-id";
/// Header carrying the delivery timestamp, in Unix seconds.
pub const TIMESTAMP_HEADER: &str = "webhook-timestamp";
/// Header carrying one or more space-separated signatures.
pub const SIGNATURE_HEADER: &str = "webhook-signature";
/// Signature scheme version produced by this crate.
pub const SIGNATURE_VERSION: &str = "v1";
/// Optional prefix on base64-encoded secrets.
pub const SECRET_PREFIX: &str = "whsec_";
/// Default allowed clock skew, in seconds (5 minutes).
pub const DEFAULT_TOLERANCE_SECS: i64 = 5 * 60;

type HmacSha256 = Hmac<Sha256>;

/// Errors produced while signing or verifying.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SigningError {
    /// The configured secret was not valid base64 after stripping `whsec_`.
    #[error("secret is not valid base64")]
    InvalidSecret,
    /// A timestamp header could not be parsed as Unix seconds.
    #[error("invalid {TIMESTAMP_HEADER} header")]
    InvalidTimestamp,
    /// The timestamp is outside the configured tolerance.
    #[error("timestamp is outside the allowed tolerance")]
    StaleTimestamp,
    /// No signature in the header matched a configured key.
    #[error("no signature matched")]
    NoMatchingSignature,
}

/// Signs relay-to-downstream envelopes.
#[derive(Clone)]
pub struct WebhookSigner {
    key: Vec<u8>,
}

impl fmt::Debug for WebhookSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookSigner")
            .field("key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl WebhookSigner {
    /// Build a signer from a Standard Webhooks secret, e.g.
    /// `whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw`.
    pub fn from_secret(secret: &str) -> Result<Self, SigningError> {
        Ok(Self {
            key: decode_secret(secret)?,
        })
    }

    /// Build a signer from raw key bytes (already base64-decoded).
    pub fn from_key(key: impl Into<Vec<u8>>) -> Self {
        Self { key: key.into() }
    }

    /// Produce a `webhook-signature` value for the given envelope.
    pub fn signature(&self, id: &str, timestamp: i64, body: &[u8]) -> String {
        let mac = self.compute(id, &timestamp.to_string(), body);
        format!("{SIGNATURE_VERSION},{}", STANDARD.encode(mac))
    }

    /// Produce a `webhook-signature` value using the current Unix time.
    pub fn signature_now(&self, id: &str, body: &[u8]) -> (i64, String) {
        let timestamp = unix_now_secs();
        (timestamp, self.signature(id, timestamp, body))
    }

    fn compute(&self, id: &str, timestamp: &str, body: &[u8]) -> [u8; 32] {
        let mut mac =
            HmacSha256::new_from_slice(&self.key).expect("HMAC accepts keys of any length");
        update_signed_content(&mut mac, id, timestamp, body);
        mac.finalize().into_bytes().into()
    }
}

/// Verifies relay-to-downstream envelopes.
#[derive(Clone)]
pub struct WebhookVerifier {
    keys: Vec<Vec<u8>>,
    tolerance_secs: i64,
}

impl fmt::Debug for WebhookVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookVerifier")
            .field("keys", &"<redacted>")
            .field("tolerance_secs", &self.tolerance_secs)
            .finish_non_exhaustive()
    }
}

impl WebhookVerifier {
    /// Build a verifier that accepts any of the given Standard Webhooks
    /// secrets. Pass both the active and the previous secret during rotation.
    pub fn from_secrets<I, S>(secrets: I) -> Result<Self, SigningError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let keys = secrets
            .into_iter()
            .map(|secret| decode_secret(secret.as_ref()))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            keys,
            tolerance_secs: DEFAULT_TOLERANCE_SECS,
        })
    }

    /// Build a verifier from raw key bytes.
    pub fn from_keys(keys: Vec<Vec<u8>>) -> Self {
        Self {
            keys,
            tolerance_secs: DEFAULT_TOLERANCE_SECS,
        }
    }

    /// Override the allowed clock skew.
    #[must_use]
    pub fn with_tolerance_secs(mut self, tolerance_secs: i64) -> Self {
        self.tolerance_secs = tolerance_secs;
        self
    }

    /// Verify an envelope against the current time.
    pub fn verify(
        &self,
        id: &str,
        timestamp: &str,
        signature_header: &str,
        body: &[u8],
    ) -> Result<(), SigningError> {
        self.verify_at(id, timestamp, signature_header, body, unix_now_secs())
    }

    /// Verify an envelope against an explicit `now`, in Unix seconds.
    ///
    /// The timestamp is checked against `now` and then used verbatim in the
    /// signed content, exactly as the sender wrote it.
    pub fn verify_at(
        &self,
        id: &str,
        timestamp: &str,
        signature_header: &str,
        body: &[u8],
        now: i64,
    ) -> Result<(), SigningError> {
        let parsed = timestamp
            .parse::<i64>()
            .map_err(|_| SigningError::InvalidTimestamp)?;

        let tolerance = u64::try_from(self.tolerance_secs).unwrap_or(0);
        if now.abs_diff(parsed) > tolerance {
            return Err(SigningError::StaleTimestamp);
        }

        for entry in signature_header.split_whitespace() {
            let Some((version, encoded)) = entry.split_once(',') else {
                continue;
            };
            if version != SIGNATURE_VERSION {
                continue;
            }
            let Ok(expected) = STANDARD.decode(encoded) else {
                continue;
            };

            for key in &self.keys {
                let mut mac =
                    HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
                update_signed_content(&mut mac, id, timestamp, body);
                if mac.verify_slice(&expected).is_ok() {
                    return Ok(());
                }
            }
        }

        Err(SigningError::NoMatchingSignature)
    }
}

fn update_signed_content(mac: &mut HmacSha256, id: &str, timestamp: &str, body: &[u8]) {
    mac.update(id.as_bytes());
    mac.update(b".");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
}

fn decode_secret(secret: &str) -> Result<Vec<u8>, SigningError> {
    let encoded = secret.strip_prefix(SECRET_PREFIX).unwrap_or(secret);
    let decoded = STANDARD
        .decode(encoded)
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        .map_err(|_| SigningError::InvalidSecret)?;
    if decoded.is_empty() {
        return Err(SigningError::InvalidSecret);
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Official example secret from the Standard Webhooks documentation.
    const SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";

    #[test]
    fn matches_cross_language_test_vector() {
        let signer = WebhookSigner::from_secret(SECRET).unwrap();
        let signature = signer.signature(
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            1_614_265_330,
            br#"{"test": 2432232314}"#,
        );
        assert_eq!(signature, "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=");
    }

    #[test]
    fn signs_and_verifies_round_trip() {
        let signer = WebhookSigner::from_secret(SECRET).unwrap();
        let verifier = WebhookVerifier::from_secrets([SECRET]).unwrap();
        let body = br#"{"hello":"world"}"#;
        let timestamp = 1_700_000_000;

        let signature = signer.signature("evt_123", timestamp, body);
        verifier
            .verify_at(
                "evt_123",
                &timestamp.to_string(),
                &signature,
                body,
                timestamp,
            )
            .unwrap();
    }

    #[test]
    fn rejects_tampered_body() {
        let signer = WebhookSigner::from_secret(SECRET).unwrap();
        let verifier = WebhookVerifier::from_secrets([SECRET]).unwrap();
        let timestamp = 1_700_000_000;
        let signature = signer.signature("evt_123", timestamp, br#"{"amount":10}"#);

        let err = verifier
            .verify_at(
                "evt_123",
                &timestamp.to_string(),
                &signature,
                br#"{"amount":99}"#,
                timestamp,
            )
            .unwrap_err();
        assert_eq!(err, SigningError::NoMatchingSignature);
    }

    #[test]
    fn rejects_stale_timestamp() {
        let signer = WebhookSigner::from_secret(SECRET).unwrap();
        let verifier = WebhookVerifier::from_secrets([SECRET]).unwrap();
        let timestamp = 1_700_000_000;
        let signature = signer.signature("evt_123", timestamp, b"body");

        let err = verifier
            .verify_at(
                "evt_123",
                &timestamp.to_string(),
                &signature,
                b"body",
                timestamp + DEFAULT_TOLERANCE_SECS + 1,
            )
            .unwrap_err();
        assert_eq!(err, SigningError::StaleTimestamp);
    }

    #[test]
    fn accepts_signature_from_previous_secret_during_rotation() {
        let old_secret = "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let new_secret = SECRET;
        let signer = WebhookSigner::from_secret(old_secret).unwrap();
        let verifier = WebhookVerifier::from_secrets([new_secret, old_secret]).unwrap();
        let timestamp = 1_700_000_000;
        let signature = signer.signature("evt_123", timestamp, b"body");

        verifier
            .verify_at(
                "evt_123",
                &timestamp.to_string(),
                &signature,
                b"body",
                timestamp,
            )
            .unwrap();
    }

    #[test]
    fn accepts_any_matching_entry_from_multiple_signatures() {
        let signer = WebhookSigner::from_secret(SECRET).unwrap();
        let verifier = WebhookVerifier::from_secrets([SECRET]).unwrap();
        let timestamp = 1_700_000_000;
        let good = signer.signature("evt_123", timestamp, b"body");
        let header = format!("v1,bm90LXRoZS1zaWduYXR1cmU= {good}");

        verifier
            .verify_at(
                "evt_123",
                &timestamp.to_string(),
                &header,
                b"body",
                timestamp,
            )
            .unwrap();
    }

    #[test]
    fn ignores_unknown_signature_versions() {
        let signer = WebhookSigner::from_secret(SECRET).unwrap();
        let verifier = WebhookVerifier::from_secrets([SECRET]).unwrap();
        let timestamp = 1_700_000_000;
        let signature = signer.signature("evt_123", timestamp, b"body");
        let header = signature.replacen("v1,", "v2,", 1);

        let err = verifier
            .verify_at(
                "evt_123",
                &timestamp.to_string(),
                &header,
                b"body",
                timestamp,
            )
            .unwrap_err();
        assert_eq!(err, SigningError::NoMatchingSignature);
    }

    #[test]
    fn rejects_invalid_secret() {
        let err = match WebhookSigner::from_secret("whsec_!!!not-base64!!!") {
            Ok(_) => panic!("expected an invalid-secret error"),
            Err(err) => err,
        };
        assert_eq!(err, SigningError::InvalidSecret);
    }

    #[test]
    fn rejects_empty_secret() {
        assert_eq!(
            WebhookSigner::from_secret("").unwrap_err(),
            SigningError::InvalidSecret
        );
        assert_eq!(
            WebhookSigner::from_secret("whsec_").unwrap_err(),
            SigningError::InvalidSecret
        );
        assert_eq!(
            WebhookVerifier::from_secrets([""]).unwrap_err(),
            SigningError::InvalidSecret
        );
    }

    #[test]
    fn extreme_timestamp_does_not_overflow() {
        let verifier = WebhookVerifier::from_secrets([SECRET]).unwrap();
        let err = verifier
            .verify_at(
                "evt_123",
                &i64::MIN.to_string(),
                "v1,abc",
                b"body",
                i64::MAX,
            )
            .unwrap_err();
        assert_eq!(err, SigningError::StaleTimestamp);
    }

    #[test]
    fn rejects_unparseable_timestamp() {
        let verifier = WebhookVerifier::from_secrets([SECRET]).unwrap();
        let err = verifier
            .verify_at("evt_123", "not-a-timestamp", "v1,abc", b"body", 0)
            .unwrap_err();
        assert_eq!(err, SigningError::InvalidTimestamp);
    }
}
