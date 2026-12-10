//! Provider-specific ingress verification.
//!
//! [`generic`] holds the config-driven verifier used at runtime; the other
//! modules are reference implementations that keep the official provider test
//! vectors (and history) available.

pub mod generic;
pub mod mengantar;
pub mod shopee;
