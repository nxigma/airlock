//! Delivery worker for airlock-relay.
//!
//! SQLite is the queue: the worker polls [`storage::Storage::claim_due`],
//! re-signs each event as a Standard Webhooks envelope, POSTs it to the
//! downstream receiver, and applies the retry rules from [`domain`]. The
//! transport is abstracted by [`EnvelopeSender`] so the retry logic can be
//! tested without a live server.

mod sender;
mod targets;
mod worker;

use thiserror::Error;

pub use sender::{
    Envelope, EnvelopeSender, HttpEnvelopeSender, ORIGINAL_HEADER_PREFIX, SendFuture, SendResponse,
    TransportError,
};
pub use targets::{DeliveryTargets, InvalidTarget};
pub use worker::{AttemptRecord, DeliveryObserver, DeliveryWorker, TickReport};

/// Fatal worker errors. Per-event failures are recorded on the event instead.
#[derive(Debug, Error)]
pub enum DeliveryError {
    /// The database could not be read or updated.
    #[error(transparent)]
    Storage(#[from] storage::StorageError),
}
