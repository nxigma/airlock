//! Transport abstraction between the worker and a downstream receiver.
//!
//! The worker only needs an HTTP status code or a transport failure, so the
//! [`EnvelopeSender`] trait keeps the retry logic testable without a live
//! server. [`HttpEnvelopeSender`] is the production implementation.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use domain::{DeliveryFailure, parse_retry_after_seconds};
use reqwest::header::{CONTENT_TYPE, HeaderName, HeaderValue, RETRY_AFTER};
use signing::{ID_HEADER, SIGNATURE_HEADER, TIMESTAMP_HEADER};
use thiserror::Error;

/// A signed relay envelope ready to be delivered downstream.
#[derive(Debug)]
pub struct Envelope<'a> {
    /// Where to deliver: the provider's target URL.
    pub url: &'a str,
    /// `webhook-id` header value.
    pub id: &'a str,
    /// `webhook-timestamp` value, in Unix seconds.
    pub timestamp: i64,
    /// `webhook-signature` value, e.g. `v1,<base64>`.
    pub signature: &'a str,
    /// The raw body, signed verbatim.
    pub body: &'a [u8],
    /// W3C `traceparent` for this delivery attempt, if the event has a trace.
    pub traceparent: Option<&'a str>,
    /// The provider's original headers, sent as `X-Relay-Original-<name>`.
    /// The original `Content-Type` is also used as the request's own.
    pub original_headers: &'a [(String, String)],
}

/// Prefix for forwarded provider headers.
pub const ORIGINAL_HEADER_PREFIX: &str = "x-relay-original-";

/// What the receiver answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendResponse {
    /// HTTP status code.
    pub status: u16,
    /// `Retry-After` in milliseconds, when sent as delta-seconds.
    pub retry_after_ms: Option<i64>,
}

impl From<u16> for SendResponse {
    fn from(status: u16) -> Self {
        Self {
            status,
            retry_after_ms: None,
        }
    }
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
pub type SendFuture<'a> =
    Pin<Box<dyn Future<Output = Result<SendResponse, TransportError>> + Send + 'a>>;

/// Sends a signed envelope downstream and reports the response.
///
/// A returned status is classified with [`domain::classify_status`]; an error
/// is classified with [`domain::classify_failure`].
pub trait EnvelopeSender: Send + Sync {
    /// Deliver one envelope. Implementations must not retry on their own.
    fn send<'a>(&'a self, envelope: &'a Envelope<'_>) -> SendFuture<'a>;
}

/// [`EnvelopeSender`] backed by [`reqwest`].
///
/// One client (and connection pool) serves every target URL.
#[derive(Debug, Clone)]
pub struct HttpEnvelopeSender {
    client: reqwest::Client,
}

impl HttpEnvelopeSender {
    /// Build a sender with conservative connect and request timeouts.
    ///
    /// Redirects are never followed: a 301/302 would turn the POST into a
    /// body-less GET, and a 2xx to that GET would mark the event delivered
    /// although the receiver never saw it. A 3xx is returned as-is and is
    /// classified as permanent (DLQ), which surfaces a wrong `DeliveryUrl`.
    pub fn new() -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self::with_client(client))
    }

    /// Build a sender around an existing client, e.g. one with a shared pool.
    #[must_use]
    pub fn with_client(client: reqwest::Client) -> Self {
        Self { client }
    }
}

impl EnvelopeSender for HttpEnvelopeSender {
    fn send<'a>(&'a self, envelope: &'a Envelope<'_>) -> SendFuture<'a> {
        Box::pin(async move {
            let mut request = self.client.post(envelope.url);

            let mut content_type = "application/json";
            for (name, value) in envelope.original_headers {
                if name.eq_ignore_ascii_case("content-type") {
                    content_type = value;
                }
                let forwarded = HeaderName::from_bytes(
                    format!("{ORIGINAL_HEADER_PREFIX}{}", name.to_ascii_lowercase()).as_bytes(),
                );
                if let (Ok(forwarded), Ok(value)) = (forwarded, HeaderValue::from_str(value)) {
                    request = request.header(forwarded, value);
                }
            }
            if let Some(traceparent) = envelope.traceparent {
                request = request.header("traceparent", traceparent);
            }

            // Set last so a provider header can never override them.
            let response = request
                .header(CONTENT_TYPE, content_type)
                .header(ID_HEADER, envelope.id)
                .header(TIMESTAMP_HEADER, envelope.timestamp.to_string())
                .header(SIGNATURE_HEADER, envelope.signature)
                .body(envelope.body.to_vec())
                .send()
                .await;

            match response {
                Ok(response) => Ok(SendResponse {
                    status: response.status().as_u16(),
                    retry_after_ms: response
                        .headers()
                        .get(RETRY_AFTER)
                        .and_then(|value| value.to_str().ok())
                        .and_then(parse_retry_after_seconds),
                }),
                Err(error) if error.is_timeout() => Err(TransportError::Timeout),
                Err(error) => Err(TransportError::Connection(error.to_string())),
            }
        })
    }
}
