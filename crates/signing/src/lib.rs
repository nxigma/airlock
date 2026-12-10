//! Webhook signing and verification for airlock-relay.
//!
//! This crate currently implements the relay-to-downstream envelope: the relay
//! re-signs an accepted webhook using the [Standard Webhooks] format, and the
//! downstream receiver verifies it with the same rules.
//!
//! Provider signature verification lives in the `providers` module. Runtime
//! ingress uses the config-driven `providers::generic::ProviderVerifier`, so a
//! new provider whose scheme fits the declarative signing template can be
//! added from configuration alone. `providers::{mengantar, shopee}` remain as
//! reference implementations with the official test vectors.
//!
//! [Standard Webhooks]: https://www.standardwebhooks.com/

mod hex;
mod standard_webhooks;
mod time;

pub mod providers;

pub use providers::generic::{
    ProviderVerifier, SignatureAlgorithm, SignatureEncoding, SignatureSpec, SpecError,
    TimestampUnit, VerifyError,
};
pub use providers::mengantar::{Environment, MengantarError, MengantarVerifier};
pub use providers::shopee::{ShopeeError, ShopeeVerifier};
pub use standard_webhooks::{
    DEFAULT_TOLERANCE_SECS, ID_HEADER, SECRET_PREFIX, SIGNATURE_HEADER, SIGNATURE_VERSION,
    SigningError, TIMESTAMP_HEADER, WebhookSigner, WebhookVerifier,
};
