//! Shopee push (webhook) signature verification.
//!
//! Shopee signs `{callback_url}|{raw_body}` with HMAC-SHA256 and sends the
//! lowercase hex digest in the `Authorization` header.
//!
//! The callback URL must be the exact public URL Shopee calls. Take it from
//! per-route configuration (`public_url`), never from `X-Forwarded-*` headers:
//! those are client-controlled and would let an attacker choose the URL that
//! gets signed.
//!
//! The signature carries no timestamp, so it does not provide replay
//! protection on its own. Duplicate deliveries must be handled by the relay's
//! deduplication, not here.

use std::fmt;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use thiserror::Error;

use crate::hex;

/// Header carrying the signature.
pub const AUTHORIZATION_HEADER: &str = "authorization";

type HmacSha256 = Hmac<Sha256>;

/// Errors produced while verifying a Shopee push.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ShopeeError {
    /// The `Authorization` value was not valid hex.
    #[error("invalid {AUTHORIZATION_HEADER} header")]
    InvalidSignature,
    /// The signature did not match the URL and body.
    #[error("signature does not match")]
    SignatureMismatch,
}

/// Verifies pushes signed by Shopee.
#[derive(Clone)]
pub struct ShopeeVerifier {
    partner_key: Vec<u8>,
}

impl fmt::Debug for ShopeeVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShopeeVerifier")
            .field("partner_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl ShopeeVerifier {
    /// Build a verifier from the app's Partner Key.
    pub fn new(partner_key: impl Into<Vec<u8>>) -> Self {
        Self {
            partner_key: partner_key.into(),
        }
    }

    /// Verify a push.
    ///
    /// `callback_url` must be the exact public URL from route configuration.
    /// `signature_hex` is the raw `Authorization` header value.
    pub fn verify(
        &self,
        callback_url: &str,
        raw_body: &[u8],
        signature_hex: &str,
    ) -> Result<(), ShopeeError> {
        let received = hex::decode(signature_hex.trim()).ok_or(ShopeeError::InvalidSignature)?;

        let mut mac =
            HmacSha256::new_from_slice(&self.partner_key).expect("HMAC accepts keys of any length");
        mac.update(callback_url.as_bytes());
        mac.update(b"|");
        mac.update(raw_body);

        mac.verify_slice(&received)
            .map_err(|_| ShopeeError::SignatureMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARTNER_KEY: &[u8] = b"testpartnerkey";
    const URL: &str = "https://relay.example.com/webhooks/shopee";
    const BODY: &[u8] =
        br#"{"code":3,"shop_id":123,"timestamp":1600000000,"data":{"ordersn":"240101ABC"}}"#;
    const SIGNATURE: &str = "10e05594b86f708fad2118ee4547694af50fbe12e2d36b855d1aace5eca1e1d6";

    fn verifier() -> ShopeeVerifier {
        ShopeeVerifier::new(PARTNER_KEY)
    }

    #[test]
    fn matches_cross_language_test_vector() {
        verifier().verify(URL, BODY, SIGNATURE).unwrap();
    }

    #[test]
    fn accepts_uppercase_and_whitespace() {
        let padded = format!("  {}  ", SIGNATURE.to_uppercase());
        verifier().verify(URL, BODY, &padded).unwrap();
    }

    #[test]
    fn rejects_reconstructed_url() {
        // Signature covers the URL; a forwarded/internal URL must not verify.
        let err = verifier()
            .verify("http://internal:8080/webhooks/shopee", BODY, SIGNATURE)
            .unwrap_err();
        assert_eq!(err, ShopeeError::SignatureMismatch);
    }

    #[test]
    fn rejects_tampered_body() {
        let err = verifier()
            .verify(URL, br#"{"code":3,"shop_id":123,"data":{}}"#, SIGNATURE)
            .unwrap_err();
        assert_eq!(err, ShopeeError::SignatureMismatch);
    }

    #[test]
    fn rejects_non_hex_signature() {
        let err = verifier().verify(URL, BODY, "not-hex").unwrap_err();
        assert_eq!(err, ShopeeError::InvalidSignature);
    }
}
