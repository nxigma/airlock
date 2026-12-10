//! Transport abstraction between the worker and a downstream receiver.
//!
//! The worker only needs an HTTP status code or a transport failure, so the
//! [`EnvelopeSender`] trait keeps the retry logic testable without a live
//! server. [`HttpEnvelopeSender`] is the production implementation.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use domain::{DeliveryFailure, parse_retry_after_seconds};
use http::header::{CONTENT_TYPE, HeaderName, HeaderValue, RETRY_AFTER};
use http::{Method, Request};
use rustnx_http::{HttpClient, HttpClientError, HttpRequest};
use rustnx_telemetry::{TraceContext, parse_traceparent, with_trace_context};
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

/// [`EnvelopeSender`] backed by the RustNX [`HttpClient`].
///
/// One client (and connection pool) serves every target URL. Retries are not
/// done here: the worker persists them, so no resilience pipeline is attached.
pub struct HttpEnvelopeSender {
    client: HttpClient,
}

impl std::fmt::Debug for HttpEnvelopeSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpEnvelopeSender").finish_non_exhaustive()
    }
}

/// Longest response body read from a receiver; only the status matters.
const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024;

impl HttpEnvelopeSender {
    /// Build a sender with conservative connect and request timeouts.
    ///
    /// Redirects are never followed: a 301/302 would turn the POST into a
    /// body-less GET, and a 2xx to that GET would mark the event delivered
    /// although the receiver never saw it. A 3xx is returned as-is and is
    /// classified as permanent (DLQ), which surfaces a wrong `DeliveryUrl`.
    #[must_use]
    pub fn new() -> Self {
        let client = HttpClient::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .max_response_body_bytes(MAX_RESPONSE_BODY_BYTES)
            .build();
        Self::with_client(client)
    }

    /// Build a sender around an existing client, e.g. one with a shared pool.
    #[must_use]
    pub fn with_client(client: HttpClient) -> Self {
        Self { client }
    }
}

impl Default for HttpEnvelopeSender {
    fn default() -> Self {
        Self::new()
    }
}

/// Builds the request; header order: forwarded originals, then the relay's
/// own headers last so a provider header can never override them.
fn build_request(envelope: &Envelope<'_>) -> Result<HttpRequest, TransportError> {
    let mut builder = Request::builder().method(Method::POST).uri(envelope.url);

    let mut content_type = "application/json";
    for (name, value) in envelope.original_headers {
        if name.eq_ignore_ascii_case("content-type") {
            content_type = value;
        }
        let forwarded = HeaderName::from_bytes(
            format!("{ORIGINAL_HEADER_PREFIX}{}", name.to_ascii_lowercase()).as_bytes(),
        );
        if let (Ok(forwarded), Ok(value)) = (forwarded, HeaderValue::from_str(value)) {
            builder = builder.header(forwarded, value);
        }
    }

    let mut request = builder
        .body(Bytes::copy_from_slice(envelope.body))
        .map_err(|error| TransportError::Connection(error.to_string()))?;
    let headers = request.headers_mut();
    let relay_headers = [
        (CONTENT_TYPE.as_str(), content_type.to_string()),
        (ID_HEADER, envelope.id.to_string()),
        (TIMESTAMP_HEADER, envelope.timestamp.to_string()),
        (SIGNATURE_HEADER, envelope.signature.to_string()),
    ];
    for (name, value) in relay_headers {
        let value = HeaderValue::from_str(&value)
            .map_err(|error| TransportError::Connection(format!("{name}: {error}")))?;
        headers.insert(HeaderName::from_static(name), value);
    }
    Ok(request)
}

/// The trace this attempt continues: the envelope's `traceparent` becomes the
/// active context, and the client sends a child span of it downstream.
fn trace_context(traceparent: Option<&str>) -> TraceContext {
    traceparent
        .and_then(parse_traceparent)
        .map(|parent| TraceContext {
            trace_id: parent.trace_id,
            span_id: parent.parent_span_id,
            parent_span_id: None,
            trace_flags: parent.trace_flags,
        })
        .unwrap_or_else(TraceContext::root)
}

impl EnvelopeSender for HttpEnvelopeSender {
    fn send<'a>(&'a self, envelope: &'a Envelope<'_>) -> SendFuture<'a> {
        Box::pin(async move {
            let request = build_request(envelope)?;
            let trace = trace_context(envelope.traceparent);
            match with_trace_context(trace, self.client.send(request)).await {
                Ok(response) => Ok(SendResponse {
                    status: response.status().as_u16(),
                    retry_after_ms: response
                        .headers()
                        .get(RETRY_AFTER)
                        .and_then(|value| value.to_str().ok())
                        .and_then(parse_retry_after_seconds),
                }),
                Err(HttpClientError::Timeout) => Err(TransportError::Timeout),
                Err(error) => Err(TransportError::Connection(error.to_string())),
            }
        })
    }
}
