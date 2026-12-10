//! Config-driven webhook signature verification.
//!
//! Instead of one verifier per provider, a [`ProviderVerifier`] is described
//! declaratively by a [`SignatureSpec`]: which header carries the signature,
//! an optional timestamp header, the HMAC algorithm and encoding, and a
//! template describing exactly what the provider signs.
//!
//! The `signed_content` template may contain these placeholders:
//!
//! - `{body}` — the raw request body, verbatim.
//! - `{timestamp}` — the raw timestamp header value, verbatim.
//! - `{public_url}` — the configured public callback URL.
//! - `{provider}` — the provider name.
//!
//! Everything else in the template is signed as literal text. For example,
//! Mengantar signs `{timestamp}.{body}` and Shopee signs
//! `{public_url}|{body}`. A provider that signs only the body can leave the
//! template at its default, `{body}`.
//!
//! Because verification is data, a provider whose scheme fits these knobs can
//! be added from configuration without writing code.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512};
use thiserror::Error;

use crate::hex;

/// Default allowed clock skew when a timestamp header is configured (5 minutes).
pub const DEFAULT_MAX_AGE_MS: i64 = 5 * 60 * 1000;

/// HMAC digest used to compute the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SignatureAlgorithm {
    /// `HMAC-SHA256` (the common case).
    #[default]
    Sha256,
    /// `HMAC-SHA512`.
    Sha512,
}

/// How the signature digest is encoded in the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SignatureEncoding {
    /// Lowercase or uppercase hex.
    #[default]
    Hex,
    /// Standard, padded base64.
    Base64,
}

/// Unit of the timestamp header, when one is configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimestampUnit {
    /// Unix milliseconds (Mengantar).
    #[default]
    Milliseconds,
    /// Unix seconds.
    Seconds,
}

impl TimestampUnit {
    fn to_ms(self, value: i64) -> i64 {
        match self {
            TimestampUnit::Milliseconds => value,
            TimestampUnit::Seconds => value.saturating_mul(1_000),
        }
    }
}

/// Declarative description of how a provider signs its webhooks.
#[derive(Debug, Clone)]
pub struct SignatureSpec {
    /// Shared secret used as the HMAC key.
    pub secret: Vec<u8>,
    /// Header carrying the signature digest.
    pub signature_header: String,
    /// Header carrying the send time, if the provider signs or exposes one.
    pub timestamp_header: Option<String>,
    /// Unit of the timestamp header.
    pub timestamp_unit: TimestampUnit,
    /// Maximum allowed clock skew, in milliseconds. `None` disables the age
    /// check even when a timestamp header is present.
    pub max_age_ms: Option<i64>,
    /// How the digest is encoded in the signature header.
    pub encoding: SignatureEncoding,
    /// HMAC digest algorithm.
    pub algorithm: SignatureAlgorithm,
    /// Template describing what gets signed; see the module docs.
    pub signed_content: String,
    /// Public callback URL, required only if the template uses `{public_url}`.
    pub public_url: Option<String>,
}

impl SignatureSpec {
    /// Build a spec that signs `signed_content` with an HMAC of the given
    /// secret and reads the digest from `signature_header`.
    #[must_use]
    pub fn new(
        secret: impl Into<Vec<u8>>,
        signature_header: impl Into<String>,
        signed_content: impl Into<String>,
    ) -> Self {
        Self {
            secret: secret.into(),
            signature_header: signature_header.into(),
            timestamp_header: None,
            timestamp_unit: TimestampUnit::default(),
            max_age_ms: Some(DEFAULT_MAX_AGE_MS),
            encoding: SignatureEncoding::default(),
            algorithm: SignatureAlgorithm::default(),
            signed_content: signed_content.into(),
            public_url: None,
        }
    }

    /// Configure a timestamp header and its unit.
    #[must_use]
    pub fn with_timestamp_header(mut self, header: impl Into<String>, unit: TimestampUnit) -> Self {
        self.timestamp_header = Some(header.into());
        self.timestamp_unit = unit;
        self
    }

    /// Set the public callback URL used by the `{public_url}` placeholder.
    #[must_use]
    pub fn with_public_url(mut self, public_url: impl Into<String>) -> Self {
        self.public_url = Some(public_url.into());
        self
    }

    /// Override the allowed clock skew. `None` disables the age check.
    #[must_use]
    pub fn with_max_age_ms(mut self, max_age_ms: Option<i64>) -> Self {
        self.max_age_ms = max_age_ms;
        self
    }

    /// Override the signature encoding.
    #[must_use]
    pub fn with_encoding(mut self, encoding: SignatureEncoding) -> Self {
        self.encoding = encoding;
        self
    }

    /// Override the HMAC algorithm.
    #[must_use]
    pub fn with_algorithm(mut self, algorithm: SignatureAlgorithm) -> Self {
        self.algorithm = algorithm;
        self
    }
}

/// Errors returned when a [`ProviderVerifier`] cannot be built.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SpecError {
    /// The `signed_content` template has a `{` with no closing `}`.
    #[error("signed content has an unclosed placeholder")]
    UnclosedPlaceholder,
    /// The template references a placeholder this crate does not support.
    #[error("unknown placeholder: {0}")]
    UnknownPlaceholder(String),
    /// The template uses `{timestamp}` but no timestamp header was configured.
    #[error("signed content uses {{timestamp}} but no timestamp header is configured")]
    MissingTimestampHeader,
    /// The template uses `{public_url}` but no public URL was configured.
    #[error("signed content uses {{public_url}} but no public URL was configured")]
    MissingPublicUrl,
}

/// Errors returned when verifying a delivery.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum VerifyError {
    /// A timestamp header is configured but the request did not include it.
    #[error("missing timestamp header")]
    MissingTimestamp,
    /// The timestamp header was not an integer.
    #[error("timestamp is not a valid integer")]
    InvalidTimestamp,
    /// The timestamp is outside the configured tolerance.
    #[error("timestamp is outside the allowed tolerance")]
    StaleTimestamp,
    /// The signature header was not valid hex or base64.
    #[error("signature encoding is invalid")]
    InvalidSignature,
    /// The signature did not match the signed content.
    #[error("signature does not match")]
    SignatureMismatch,
    /// A placeholder could not be resolved at verification time.
    #[error("signed content could not be resolved")]
    UnresolvableContent,
}

/// Verifies deliveries for one provider from a declarative [`SignatureSpec`].
#[derive(Clone)]
pub struct ProviderVerifier {
    name: String,
    spec: SignatureSpec,
}

impl fmt::Debug for ProviderVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderVerifier")
            .field("name", &self.name)
            .field("secret", &"<redacted>")
            .field("signature_header", &self.spec.signature_header)
            .field("timestamp_header", &self.spec.timestamp_header)
            .field("encoding", &self.spec.encoding)
            .field("algorithm", &self.spec.algorithm)
            .field("signed_content", &self.spec.signed_content)
            .finish_non_exhaustive()
    }
}

impl ProviderVerifier {
    /// Build a verifier, validating that the signed-content template is valid
    /// and every placeholder can be resolved.
    pub fn new(name: impl Into<String>, spec: SignatureSpec) -> Result<Self, SpecError> {
        for token in template_tokens(&spec.signed_content)? {
            match token {
                "body" | "provider" => {}
                "timestamp" => {
                    if spec.timestamp_header.is_none() {
                        return Err(SpecError::MissingTimestampHeader);
                    }
                }
                "public_url" => {
                    if spec.public_url.is_none() {
                        return Err(SpecError::MissingPublicUrl);
                    }
                }
                other => return Err(SpecError::UnknownPlaceholder(other.to_owned())),
            }
        }

        Ok(Self {
            name: name.into(),
            spec,
        })
    }

    /// Provider name, as used by the `{provider}` placeholder.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Header that carries the signature digest.
    #[must_use]
    pub fn signature_header(&self) -> &str {
        &self.spec.signature_header
    }

    /// Header that carries the timestamp, if this provider sends one.
    #[must_use]
    pub fn timestamp_header(&self) -> Option<&str> {
        self.spec.timestamp_header.as_deref()
    }

    /// Verify one delivery against the current time.
    pub fn verify(
        &self,
        signature: &str,
        timestamp: Option<&str>,
        body: &[u8],
        now_ms: i64,
    ) -> Result<(), VerifyError> {
        if self.spec.timestamp_header.is_some() {
            let raw = timestamp.ok_or(VerifyError::MissingTimestamp)?;
            let parsed = raw
                .trim()
                .parse::<i64>()
                .map_err(|_| VerifyError::InvalidTimestamp)?;
            if let Some(max_age_ms) = self.spec.max_age_ms {
                let max_age_ms = u64::try_from(max_age_ms.max(0)).unwrap_or(0);
                if now_ms.abs_diff(self.spec.timestamp_unit.to_ms(parsed)) > max_age_ms {
                    return Err(VerifyError::StaleTimestamp);
                }
            }
        }

        let received = self.decode(signature.trim())?;
        let message = self.signed_message(timestamp, body)?;

        let matched = match self.spec.algorithm {
            SignatureAlgorithm::Sha256 => {
                let mut mac = Hmac::<Sha256>::new_from_slice(&self.spec.secret)
                    .expect("HMAC accepts keys of any length");
                mac.update(&message);
                mac.verify_slice(&received).is_ok()
            }
            SignatureAlgorithm::Sha512 => {
                let mut mac = Hmac::<Sha512>::new_from_slice(&self.spec.secret)
                    .expect("HMAC accepts keys of any length");
                mac.update(&message);
                mac.verify_slice(&received).is_ok()
            }
        };

        if matched {
            Ok(())
        } else {
            Err(VerifyError::SignatureMismatch)
        }
    }

    fn decode(&self, value: &str) -> Result<Vec<u8>, VerifyError> {
        match self.spec.encoding {
            SignatureEncoding::Hex => hex::decode(value).ok_or(VerifyError::InvalidSignature),
            SignatureEncoding::Base64 => STANDARD
                .decode(value)
                .map_err(|_| VerifyError::InvalidSignature),
        }
    }

    fn signed_message(&self, timestamp: Option<&str>, body: &[u8]) -> Result<Vec<u8>, VerifyError> {
        let mut out = Vec::new();
        let mut rest = self.spec.signed_content.as_str();

        loop {
            let Some(open) = rest.find('{') else {
                out.extend_from_slice(rest.as_bytes());
                break;
            };

            out.extend_from_slice(&rest.as_bytes()[..open]);
            let after = &rest[open + 1..];
            let Some(close) = after.find('}') else {
                return Err(VerifyError::UnresolvableContent);
            };

            match &after[..close] {
                "body" => out.extend_from_slice(body),
                "timestamp" => {
                    let raw = timestamp.ok_or(VerifyError::MissingTimestamp)?;
                    out.extend_from_slice(raw.as_bytes());
                }
                "public_url" => {
                    let url = self
                        .spec
                        .public_url
                        .as_deref()
                        .ok_or(VerifyError::UnresolvableContent)?;
                    out.extend_from_slice(url.as_bytes());
                }
                "provider" => out.extend_from_slice(self.name.as_bytes()),
                _ => return Err(VerifyError::UnresolvableContent),
            }

            rest = &after[close + 1..];
        }

        Ok(out)
    }
}

fn template_tokens(template: &str) -> Result<Vec<&str>, SpecError> {
    let mut tokens = Vec::new();
    let mut rest = template;

    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            return Err(SpecError::UnclosedPlaceholder);
        };
        tokens.push(&after[..close]);
        rest = &after[close + 1..];
    }

    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MENGANTAR_SECRET: &[u8] = b"testsecret";
    const MENGANTAR_TIMESTAMP: &str = "1787548800000";
    const MENGANTAR_BODY: &[u8] = br#"{"cnote_no":"JNE1234567890","order_id":"ORD-000123","courier":"JNE","status_category":"DELIVERED"}"#;
    const MENGANTAR_SIGNATURE: &str =
        "05826dec707ea7164801d952cb7eaf7ce9adc0c8aa0b93366480434164a1a111";

    const SHOPEE_KEY: &[u8] = b"testpartnerkey";
    const SHOPEE_URL: &str = "https://relay.example.com/webhooks/shopee";
    const SHOPEE_BODY: &[u8] =
        br#"{"code":3,"shop_id":123,"timestamp":1600000000,"data":{"ordersn":"240101ABC"}}"#;
    const SHOPEE_SIGNATURE: &str =
        "10e05594b86f708fad2118ee4547694af50fbe12e2d36b855d1aace5eca1e1d6";

    fn mengantar() -> ProviderVerifier {
        ProviderVerifier::new(
            "mengantar",
            SignatureSpec::new(MENGANTAR_SECRET, "x-signature", "{timestamp}.{body}")
                .with_timestamp_header("x-timestamp", TimestampUnit::Milliseconds),
        )
        .unwrap()
    }

    fn shopee() -> ProviderVerifier {
        ProviderVerifier::new(
            "shopee",
            SignatureSpec::new(SHOPEE_KEY, "authorization", "{public_url}|{body}")
                .with_public_url(SHOPEE_URL),
        )
        .unwrap()
    }

    #[test]
    fn reproduces_mengantar_test_vector() {
        mengantar()
            .verify(
                MENGANTAR_SIGNATURE,
                Some(MENGANTAR_TIMESTAMP),
                MENGANTAR_BODY,
                MENGANTAR_TIMESTAMP.parse().unwrap(),
            )
            .unwrap();
    }

    #[test]
    fn disabled_age_check_accepts_old_timestamps() {
        let verifier = ProviderVerifier::new(
            "mengantar",
            SignatureSpec::new(MENGANTAR_SECRET, "x-signature", "{timestamp}.{body}")
                .with_timestamp_header("x-timestamp", TimestampUnit::Milliseconds)
                .with_max_age_ms(None),
        )
        .unwrap();
        let a_day_later = MENGANTAR_TIMESTAMP.parse::<i64>().unwrap() + 24 * 60 * 60 * 1000;

        verifier
            .verify(
                MENGANTAR_SIGNATURE,
                Some(MENGANTAR_TIMESTAMP),
                MENGANTAR_BODY,
                a_day_later,
            )
            .unwrap();
        assert_eq!(
            verifier.verify("00", Some(MENGANTAR_TIMESTAMP), MENGANTAR_BODY, a_day_later),
            Err(VerifyError::SignatureMismatch)
        );
    }

    #[test]
    fn reproduces_shopee_test_vector() {
        shopee()
            .verify(
                SHOPEE_SIGNATURE,
                None,
                SHOPEE_BODY,
                MENGANTAR_TIMESTAMP.parse().unwrap(),
            )
            .unwrap();
    }

    #[test]
    fn rejects_tampered_body_and_stale_timestamp() {
        let err = mengantar()
            .verify(
                MENGANTAR_SIGNATURE,
                Some(MENGANTAR_TIMESTAMP),
                br#"{"status_category":"CANCELED"}"#,
                MENGANTAR_TIMESTAMP.parse().unwrap(),
            )
            .unwrap_err();
        assert_eq!(err, VerifyError::SignatureMismatch);

        let now = MENGANTAR_TIMESTAMP.parse::<i64>().unwrap() + DEFAULT_MAX_AGE_MS + 1;
        let err = mengantar()
            .verify(
                MENGANTAR_SIGNATURE,
                Some(MENGANTAR_TIMESTAMP),
                MENGANTAR_BODY,
                now,
            )
            .unwrap_err();
        assert_eq!(err, VerifyError::StaleTimestamp);
    }

    #[test]
    fn supports_base64_and_sha512() {
        let secret = b"another-secret";
        let body = b"{\"hello\":\"world\"}";
        let mut mac = Hmac::<Sha512>::new_from_slice(secret).unwrap();
        mac.update(body);
        let signature = STANDARD.encode(mac.finalize().into_bytes());

        let verifier = ProviderVerifier::new(
            "acme",
            SignatureSpec::new(secret, "x-acme-signature", "{body}")
                .with_encoding(SignatureEncoding::Base64)
                .with_algorithm(SignatureAlgorithm::Sha512),
        )
        .unwrap();

        verifier.verify(&signature, None, body, 0).unwrap();
        verifier
            .verify(&signature, None, b"tampered", 0)
            .unwrap_err();
    }

    #[test]
    fn validates_placeholders_at_build_time() {
        assert_eq!(
            ProviderVerifier::new("x", SignatureSpec::new("s", "h", "{timestamp}.{body}"))
                .unwrap_err(),
            SpecError::MissingTimestampHeader
        );
        assert_eq!(
            ProviderVerifier::new("x", SignatureSpec::new("s", "h", "{public_url}")).unwrap_err(),
            SpecError::MissingPublicUrl
        );
        assert_eq!(
            ProviderVerifier::new("x", SignatureSpec::new("s", "h", "{nope}")).unwrap_err(),
            SpecError::UnknownPlaceholder("nope".to_owned())
        );
        assert_eq!(
            ProviderVerifier::new("x", SignatureSpec::new("s", "h", "{body")).unwrap_err(),
            SpecError::UnclosedPlaceholder
        );
    }
}
