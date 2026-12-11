//! HTTP handlers: provider ingress and admin replay.

use domain::{EventId, Provider, WebhookEvent};
use http::StatusCode;
use rustnx::telemetry::{MetricsRegistry, TraceContext};
use rustnx::web::{FromServices, RequestContext, Results, WebResponse, WebResult};
use serde_json::json;
use storage::{InsertOutcome, Storage, StorageError};

use crate::admin::{AdminTokens, AuthError};
use crate::providers::ProviderRegistry;

const INGEST_COUNTER: &str = "airlock_ingest_total";
const INGEST_HELP: &str = "Inbound webhooks by provider and result";

/// Headers never stored or forwarded: hop-by-hop and connection-level
/// headers, cookies, and trace headers (the relay sends its own).
const DROPPED_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "cookie",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "traceparent",
    "tracestate",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// `POST /webhooks/:provider`.
///
/// The provider is resolved from configuration, so adding one requires no new
/// handler or route.
pub async fn ingest_webhook(
    ctx: RequestContext,
    FromServices(storage): FromServices<Storage>,
    FromServices(registry): FromServices<ProviderRegistry>,
    FromServices(metrics): FromServices<MetricsRegistry>,
    FromServices(live): FromServices<crate::live::LiveFeed>,
) -> WebResult<WebResponse> {
    let Some(name) = ctx.param("provider") else {
        return Ok(Results::not_found("unknown provider"));
    };
    let Some(entry) = registry.get(name) else {
        return Ok(Results::not_found("unknown provider"));
    };

    let Some(signature) = ctx.header(entry.verifier.signature_header()) else {
        // Counted: a proxy that drops the header (nginx drops names with
        // underscores by default) shows up here, not as a bad signature.
        count(&metrics, &entry.provider, "missing_header");
        tracing::warn!(
            provider = entry.provider.as_str(),
            header = entry.verifier.signature_header(),
            "rejected webhook: missing signature header"
        );
        return Ok(Results::problem(
            StatusCode::BAD_REQUEST,
            "Bad Request",
            "missing signature header",
        ));
    };
    let timestamp = entry
        .verifier
        .timestamp_header()
        .and_then(|header| ctx.header(header));
    if entry.verifier.timestamp_header().is_some() && timestamp.is_none() {
        count(&metrics, &entry.provider, "missing_header");
        tracing::warn!(
            provider = entry.provider.as_str(),
            header = entry.verifier.timestamp_header().unwrap_or_default(),
            "rejected webhook: missing timestamp header"
        );
        return Ok(Results::problem(
            StatusCode::BAD_REQUEST,
            "Bad Request",
            "missing timestamp header",
        ));
    }

    if entry
        .verifier
        .verify(signature, timestamp, ctx.body(), crate::unix_now_ms())
        .is_err()
    {
        count(&metrics, &entry.provider, "bad_signature");
        tracing::warn!(
            provider = entry.provider.as_str(),
            "rejected webhook: invalid signature or stale timestamp"
        );
        return Ok(Results::problem(
            StatusCode::UNAUTHORIZED,
            "Unauthorized",
            "invalid signature",
        ));
    }

    let traceparent = ctx
        .get_typed_item::<TraceContext>()
        .map(|trace| trace.to_traceparent());
    accept(
        &ctx,
        original_headers(&ctx),
        traceparent,
        &entry.provider,
        &storage,
        &metrics,
        &live,
    )
    .await
}

/// The provider's request headers worth keeping for audit and forwarding.
fn original_headers(ctx: &RequestContext) -> Vec<(String, String)> {
    ctx.headers()
        .iter()
        .filter(|(name, _)| !DROPPED_HEADERS.contains(&name.as_str()))
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_owned(), value.to_owned()))
        })
        .collect()
}

/// `POST /admin/events/:id/replay`.
///
/// Requires `Authorization: Bearer <admin token>`; the audited actor is the
/// name the token is configured under.
pub async fn replay_event(
    ctx: RequestContext,
    FromServices(storage): FromServices<Storage>,
    FromServices(admins): FromServices<AdminTokens>,
    FromServices(live): FromServices<crate::live::LiveFeed>,
) -> WebResult<WebResponse> {
    let actor = match admins.authenticate(ctx.header("authorization")) {
        Ok(actor) => actor,
        Err(AuthError::Disabled) => return Ok(Results::not_found("not found")),
        Err(AuthError::Unauthorized) => {
            return Ok(Results::problem(
                StatusCode::UNAUTHORIZED,
                "Unauthorized",
                "missing or invalid admin token",
            ));
        }
    };
    let Some(id) = ctx.param("id") else {
        return Ok(Results::not_found("event not found"));
    };

    let event_id = EventId::from_raw(id.to_owned());
    match storage
        .request_replay(&event_id, actor, crate::unix_now_ms())
        .await
    {
        Ok(audit) => {
            live.replayed(audit.event_id.as_str(), &audit.actor);
            Results::json(
                StatusCode::OK,
                &json!({
                    "event_id": audit.event_id.as_str(),
                    "actor": audit.actor,
                    "requested_at_ms": audit.requested_at_ms,
                }),
            )
        }
        Err(StorageError::NotFound(_)) => Ok(Results::not_found("event not found")),
        Err(error) => Ok(Results::problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal Server Error",
            error.to_string(),
        )),
    }
}

async fn accept(
    ctx: &RequestContext,
    headers: Vec<(String, String)>,
    traceparent: Option<String>,
    provider: &Provider,
    storage: &Storage,
    metrics: &MetricsRegistry,
    live: &crate::live::LiveFeed,
) -> WebResult<WebResponse> {
    let mut event = WebhookEvent::with_default_deadline(
        provider.clone(),
        None,
        ctx.body().to_vec(),
        crate::unix_now_ms(),
    )
    .with_original_headers(headers);
    if let Some(traceparent) = traceparent {
        event = event.with_traceparent(traceparent);
    }

    match storage.insert_event(&event).await {
        Ok(InsertOutcome::Inserted { id }) => {
            count(metrics, provider, "accepted");
            live.ingested(&event);
            tracing::info!(
                event_id = id.as_str(),
                provider = provider.as_str(),
                bytes = ctx.body().len(),
                "accepted webhook"
            );
            Results::json(
                StatusCode::OK,
                &json!({ "event_id": id.as_str(), "duplicate": false }),
            )
        }
        Ok(InsertOutcome::Duplicate { existing_id }) => {
            count(metrics, provider, "duplicate");
            tracing::info!(
                event_id = existing_id.as_str(),
                provider = provider.as_str(),
                "duplicate webhook; already stored"
            );
            Results::json(
                StatusCode::OK,
                &json!({ "event_id": existing_id.as_str(), "duplicate": true }),
            )
        }
        Err(error) => {
            count(metrics, provider, "error");
            tracing::error!(
                provider = provider.as_str(),
                error = %error,
                "failed to store webhook"
            );
            Ok(Results::problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal Server Error",
                error.to_string(),
            ))
        }
    }
}

fn count(metrics: &MetricsRegistry, provider: &Provider, result: &str) {
    metrics.increment_counter(
        INGEST_COUNTER,
        INGEST_HELP,
        &[("provider", provider.as_str()), ("result", result)],
        1,
    );
}
