//! HTTP handlers: provider ingress and admin replay.

use domain::{EventId, Provider, WebhookEvent};
use http::StatusCode;
use rustnx::telemetry::MetricsRegistry;
use rustnx::web::{FromServices, RequestContext, Results, WebResponse, WebResult};
use serde_json::json;
use storage::{InsertOutcome, Storage, StorageError};

use crate::admin::{AdminTokens, AuthError};
use crate::providers::ProviderRegistry;

const INGEST_COUNTER: &str = "relaygate_ingest_total";
const INGEST_HELP: &str = "Inbound webhooks by provider and result";

/// `POST /webhooks/:provider`.
///
/// The provider is resolved from configuration, so adding one requires no new
/// handler or route.
pub async fn ingest_webhook(
    ctx: RequestContext,
    FromServices(storage): FromServices<Storage>,
    FromServices(registry): FromServices<ProviderRegistry>,
    FromServices(metrics): FromServices<MetricsRegistry>,
) -> WebResult<WebResponse> {
    let Some(name) = ctx.param("provider") else {
        return Ok(Results::not_found("unknown provider"));
    };
    let Some(entry) = registry.get(name) else {
        return Ok(Results::not_found("unknown provider"));
    };

    let Some(signature) = ctx.header(entry.verifier.signature_header()) else {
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
        return Ok(Results::problem(
            StatusCode::UNAUTHORIZED,
            "Unauthorized",
            "invalid signature",
        ));
    }

    accept(ctx.body(), &entry.provider, &storage, &metrics).await
}

/// `POST /admin/events/:id/replay`.
///
/// Requires `Authorization: Bearer <admin token>`; the audited actor is the
/// name the token is configured under.
pub async fn replay_event(
    ctx: RequestContext,
    FromServices(storage): FromServices<Storage>,
    FromServices(admins): FromServices<AdminTokens>,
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
        Ok(audit) => Results::json(
            StatusCode::OK,
            &json!({
                "event_id": audit.event_id.as_str(),
                "actor": audit.actor,
                "requested_at_ms": audit.requested_at_ms,
            }),
        ),
        Err(StorageError::NotFound(_)) => Ok(Results::not_found("event not found")),
        Err(error) => Ok(Results::problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal Server Error",
            error.to_string(),
        )),
    }
}

async fn accept(
    body: &[u8],
    provider: &Provider,
    storage: &Storage,
    metrics: &MetricsRegistry,
) -> WebResult<WebResponse> {
    let event = WebhookEvent::with_default_deadline(
        provider.clone(),
        None,
        body.to_vec(),
        crate::unix_now_ms(),
    );

    match storage.insert_event(&event).await {
        Ok(InsertOutcome::Inserted { id }) => {
            count(metrics, provider, "accepted");
            Results::json(
                StatusCode::OK,
                &json!({ "event_id": id.as_str(), "duplicate": false }),
            )
        }
        Ok(InsertOutcome::Duplicate { existing_id }) => {
            count(metrics, provider, "duplicate");
            Results::json(
                StatusCode::OK,
                &json!({ "event_id": existing_id.as_str(), "duplicate": true }),
            )
        }
        Err(error) => {
            count(metrics, provider, "error");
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
