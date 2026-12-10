//! Transport abstraction between the worker and a downstream receiver.
//!
//! The worker only needs an HTTP status code or a transport failure, so the
//! [`EnvelopeSender`] trait keeps the retry logic testable without a live
//! server. [`HttpEnvelopeSender`] is the production implementation.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use domain::DeliveryFailure;
use reqwest::header::CONTENT_TYPE;
use signing::{ID_HEADER, SIGNATURE_HEADER, TIMESTAMP_HEADER};
use thiserror::Error;

/// A signed relay envelope ready to be delivered downstream.
#[derive(Debug)]
pub struct Envelope<'a> {
    /// `webhook-id` header value.
    pub id: &'a str,
    /// `webhook-timestamp` value, in Unix seconds.
    pub timestamp: i64,
    /// `webhook-signature` value, e.g. `v1,<base64>`.
    pub signature: &'a str,
    /// The raw body, signed verbatim.
    pub body: &'a [u8],
}

/// A failure that happened before an HTTP response was received.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum TransportError {
    /// The request exceeded its deadline.
    #[error("request timed out")]
    Timeout,
    /// The connection could not be established or was dropped.
    #[error("connection failed: {0}")]
    Connection(String),
}

impl TransportError {
    /// Map to the domain-level failure used by retry classification.
    #[must_use]
    pub fn as_failure(&self) -> DeliveryFailure {
        match self {
            TransportError::Timeout => DeliveryFailure::Timeout,
            TransportError::Connection(_) => DeliveryFailure::Connection,
        }
    }
}

/// Boxed future returned by [`EnvelopeSender::send`].
pub type SendFuture<'a> = Pin<Box<dyn Future<Output = Result<u16, TransportError>> + Send + 'a>>;

/// Sends a signed envelope downstream and reports the HTTP status.
///
/// A returned status is classified with [`domain::classify_status`]; an error
/// is classified with [`domain::classify_failure`].
pub trait EnvelopeSender: Send + Sync {
    /// Deliver one envelope. Implementations must not retry on their own.
    fn send<'a>(&'a self, envelope: &'a Envelope<'_>) -> SendFuture<'a>;
}

/// [`EnvelopeSender`] backed by [`reqwest`].
#[derive(Debug, Clone)]
pub struct HttpEnvelopeSender {
    client: reqwest::Client,
    url: String,
}

impl HttpEnvelopeSender {
    /// Build a sender for `url` with conservative connect and request timeouts.
    ///
    /// Redirects are never followed: a 301/302 would turn the POST into a
    /// body-less GET, and a 2xx to that GET would mark the event delivered
    /// although the receiver never saw it. A 3xx is returned as-is and is
    /// classified as permanent (DLQ), which surfaces a wrong `DeliveryUrl`.
    pub fn new(url: impl Into<String>) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self::with_client(client, url))
    }

    /// Build a sender around an existing client, e.g. one with a shared pool.
    #[must_use]
    pub fn with_client(client: reqwest::Client, url: impl Into<String>) -> Self {
        Self {
            client,
            url: url.into(),
        }
    }
}

impl EnvelopeSender for HttpEnvelopeSender {
    fn send<'a>(&'a self, envelope: &'a Envelope<'_>) -> SendFuture<'a> {
        Box::pin(async move {
            let response = self
                .client
                .post(&self.url)
                .header(ID_HEADER, envelope.id)
                .header(TIMESTAMP_HEADER, envelope.timestamp.to_string())
                .header(SIGNATURE_HEADER, envelope.signature)
                .header(CONTENT_TYPE, "application/json")
                .body(envelope.body.to_vec())
                .send()
                .await;

            match response {
                Ok(response) => Ok(response.status().as_u16()),
                Err(error) if error.is_timeout() => Err(TransportError::Timeout),
                Err(error) => Err(TransportError::Connection(error.to_string())),
            }
        })
    }
}
