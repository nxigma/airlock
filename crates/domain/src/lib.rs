//! Core types and rules for airlock-relay.
//!
//! This crate is pure: no I/O, no database. Storage, the delivery worker, and
//! the admin API all depend on these types so that status and retry rules are
//! defined in exactly one place.

mod delivery;
mod event;
mod provider;
mod replay;
mod status;
mod trace;

pub use delivery::{
    DEFAULT_MAX_TOTAL_MS, DeliveryFailure, DeliveryOutcome, RetryPolicy, RetrySchedule,
    classify_failure, classify_status, parse_retry_after_seconds,
};
pub use event::{EventId, WebhookEvent, dedup_value, sha256_hex};
pub use provider::{ParseProviderError, Provider};
pub use replay::{EmptyActor, ReplayAudit};
pub use status::{EventStatus, ParseStatusError};
pub use trace::{child_traceparent, root_traceparent};
