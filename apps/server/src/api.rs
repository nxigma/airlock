//! JSON API for the admin UI, on the internal listener.
//!
//! Every endpoint but `POST /api/session` needs a session cookie or an
//! `Authorization: Bearer <admin token>`. With no `Admin:Tokens` configured
//! the whole API answers 404, like the rest of the admin surface.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use domain::{EventId, EventStatus};
use http::{Method, StatusCode};
use rustnx::web::{
    FromBody, FromQuery, FromServices, IntoResponse, RequestContext, Results, WebResponse,
    WebResult, append_set_cookie,
};
use serde::Deserialize;
use serde_json::{Value, json};
use storage::{EventCursor, EventFilter, EventSummary, Storage, StorageError};

use crate::admin::{AdminTokens, AuthError};
use crate::live::LiveFeed;
use crate::providers::ProviderRegistry;
use crate::session::{CSRF_HEADER, Sessions};

const DEFAULT_PAGE: u32 = 50;

/// Who is calling, and how they proved it.
struct Caller {
    actor: String,
}

/// Authenticate a request by bearer token or session cookie.
fn authorize(
    ctx: &RequestContext,
    admins: &AdminTokens,
    sessions: &Sessions,
) -> Result<Caller, WebResponse> {
    if !admins.is_enabled() {
        return Err(Results::not_found("not found"));
    }

    if let Some(authorization) = ctx.header("authorization") {
        return admins
            .authenticate(Some(authorization))
            .map(|actor| Caller {
                actor: actor.to_owned(),
            })
            .map_err(|_| unauthorized("invalid admin token"));
    }

    let actor = Sessions::from_cookie_header(ctx.header("cookie"))
        .and_then(|value| sessions.verify(value, crate::unix_now_ms()))
        // A token removed from the config ends its sessions too.
        .filter(|actor| admins.has_actor(actor))
        .ok_or_else(|| unauthorized("sign in first"))?;

    if !is_safe(ctx.method()) && ctx.header(CSRF_HEADER).is_none() {
        return Err(Results::problem(
            StatusCode::FORBIDDEN,
            "Forbidden",
            format!("missing {CSRF_HEADER} header"),
        ));
    }
    Ok(Caller { actor })
}

fn is_safe(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

fn unauthorized(detail: &str) -> WebResponse {
    Results::problem(StatusCode::UNAUTHORIZED, "Unauthorized", detail)
}

fn storage_error(error: &StorageError) -> WebResponse {
    tracing::error!(error = %error, "admin API storage error");
    Results::problem(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Internal Server Error",
        "storage error",
    )
}

macro_rules! authorized {
    ($ctx:expr, $admins:expr, $sessions:expr) => {
        match authorize(&$ctx, &$admins, &$sessions) {
            Ok(caller) => caller,
            Err(response) => return Ok(response),
        }
    };
}

// ---- session ----------------------------------------------------------------

#[derive(Deserialize)]
pub struct SignIn {
    token: String,
}

/// `POST /api/session` `{ "token": "..." }`: exchange an admin token for a
/// session cookie.
pub async fn sign_in(
    FromServices(admins): FromServices<AdminTokens>,
    FromServices(sessions): FromServices<Sessions>,
    FromBody(body): FromBody<SignIn>,
) -> WebResult<WebResponse> {
    let actor = match admins.authenticate_token(&body.token) {
        Ok(actor) => actor.to_owned(),
        Err(AuthError::Disabled) => return Ok(Results::not_found("not found")),
        Err(AuthError::Unauthorized) => {
            tracing::warn!("admin UI sign-in with an unknown token");
            return Ok(unauthorized("unknown token"));
        }
    };

    let (value, expires_at_ms) = sessions.issue(&actor, crate::unix_now_ms());
    tracing::info!(actor = actor.as_str(), "admin UI sign-in");
    let mut response = Results::json(
        StatusCode::OK,
        &json!({ "actor": actor, "expires_at_ms": expires_at_ms }),
    )?;
    append_set_cookie(&mut response, &sessions.set_cookie(&value));
    Ok(response)
}

/// `GET /api/session`: who is signed in.
pub async fn current_session(
    ctx: RequestContext,
    FromServices(admins): FromServices<AdminTokens>,
    FromServices(sessions): FromServices<Sessions>,
) -> WebResult<WebResponse> {
    let caller = authorized!(ctx, admins, sessions);
    Results::json(StatusCode::OK, &json!({ "actor": caller.actor }))
}

/// `DELETE /api/session`: sign out.
pub async fn sign_out(FromServices(sessions): FromServices<Sessions>) -> WebResult<WebResponse> {
    let mut response = Results::no_content();
    append_set_cookie(&mut response, &sessions.clear_cookie());
    Ok(response)
}

// ---- overview ---------------------------------------------------------------

/// `GET /api/overview`: queue state, counts per provider and status, and the
/// configured providers.
pub async fn overview(
    ctx: RequestContext,
    FromServices(admins): FromServices<AdminTokens>,
    FromServices(sessions): FromServices<Sessions>,
    FromServices(storage): FromServices<Storage>,
    FromServices(registry): FromServices<ProviderRegistry>,
) -> WebResult<WebResponse> {
    authorized!(ctx, admins, sessions);
    let (stats, counts) = match tokio::try_join!(storage.queue_stats(), storage.status_counts()) {
        Ok(result) => result,
        Err(error) => return Ok(storage_error(&error)),
    };
    let now_ms = crate::unix_now_ms();

    Results::json(
        StatusCode::OK,
        &json!({
            "now_ms": now_ms,
            "version": env!("CARGO_PKG_VERSION"),
            "queue": {
                "pending": stats.pending,
                "retrying": stats.retrying,
                "delivering": stats.delivering,
                "dead": stats.dead,
                "depth": stats.depth(),
                "oldest_pending_at_ms": stats.oldest_pending_at_ms,
            },
            "counts": counts.iter().map(|count| json!({
                "provider": count.provider,
                "status": count.status.as_str(),
                "count": count.count,
            })).collect::<Vec<_>>(),
            "providers": registry.names(),
        }),
    )
}

// ---- live feed --------------------------------------------------------------

/// `GET /api/stream`: Server-Sent Events with `ingested`, `attempt`,
/// `replayed`, `dlq_replayed` and `purged` messages (ids, statuses and counts
/// only). Ends when the client disconnects or the server shuts down.
pub async fn stream(
    ctx: RequestContext,
    FromServices(admins): FromServices<AdminTokens>,
    FromServices(sessions): FromServices<Sessions>,
    FromServices(live): FromServices<LiveFeed>,
) -> WebResult<WebResponse> {
    authorized!(ctx, admins, sessions);
    Results::sse_from_broadcast(live.subscribe())
        .with_keep_alive(std::time::Duration::from_secs(15))
        .with_cancellation(ctx.cancellation_token().clone())
        .into_response()
}

// ---- events -----------------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct ListQuery {
    status: Option<String>,
    provider: Option<String>,
    from_ms: Option<i64>,
    to_ms: Option<i64>,
    cursor: Option<String>,
    limit: Option<u32>,
}

/// `GET /api/events?status=&provider=&from_ms=&to_ms=&cursor=&limit=`
pub async fn list_events(
    ctx: RequestContext,
    FromServices(admins): FromServices<AdminTokens>,
    FromServices(sessions): FromServices<Sessions>,
    FromServices(storage): FromServices<Storage>,
    FromQuery(query): FromQuery<ListQuery>,
) -> WebResult<WebResponse> {
    authorized!(ctx, admins, sessions);

    let status = match non_empty(query.status) {
        Some(raw) => match raw.to_ascii_uppercase().parse::<EventStatus>() {
            Ok(status) => Some(status),
            Err(_) => return Ok(bad_request(&format!("unknown status {raw:?}"))),
        },
        None => None,
    };
    let after = match non_empty(query.cursor) {
        Some(raw) => match EventCursor::decode(&raw) {
            Some(cursor) => Some(cursor),
            None => return Ok(bad_request("invalid cursor")),
        },
        None => None,
    };

    let filter = EventFilter {
        status,
        provider: non_empty(query.provider),
        received_from_ms: query.from_ms,
        received_to_ms: query.to_ms,
        after,
        limit: query.limit.unwrap_or(DEFAULT_PAGE),
    };
    let page = match storage.list_events(&filter).await {
        Ok(page) => page,
        Err(error) => return Ok(storage_error(&error)),
    };

    Results::json(
        StatusCode::OK,
        &json!({
            "events": page.events.iter().map(summary_json).collect::<Vec<_>>(),
            "next_cursor": page.next.map(|cursor| cursor.encode()),
        }),
    )
}

/// `GET /api/events/:id`: the event with its body, headers, attempts and
/// replay audits.
pub async fn event_detail(
    ctx: RequestContext,
    FromServices(admins): FromServices<AdminTokens>,
    FromServices(sessions): FromServices<Sessions>,
    FromServices(storage): FromServices<Storage>,
    FromServices(registry): FromServices<ProviderRegistry>,
) -> WebResult<WebResponse> {
    authorized!(ctx, admins, sessions);
    let Some(id) = ctx.param("id") else {
        return Ok(Results::not_found("event not found"));
    };
    let id = EventId::from_raw(id.to_owned());

    let event = match storage.get_event(&id).await {
        Ok(Some(event)) => event,
        Ok(None) => return Ok(Results::not_found("event not found")),
        Err(error) => return Ok(storage_error(&error)),
    };
    let (attempts, audits) =
        match tokio::try_join!(storage.delivery_attempts(&id), storage.replay_audits(&id)) {
            Ok(result) => result,
            Err(error) => return Ok(storage_error(&error)),
        };

    let signature_header = registry
        .get(event.provider.as_str())
        .map(|entry| entry.verifier.signature_header());

    // Bodies are usually JSON text; show binary ones as base64.
    let body = match std::str::from_utf8(&event.raw_body) {
        Ok(text) => json!({ "encoding": "utf8", "data": text }),
        Err(_) => json!({ "encoding": "base64", "data": STANDARD.encode(&event.raw_body) }),
    };

    Results::json(
        StatusCode::OK,
        &json!({
            "id": event.id.as_str(),
            "provider": event.provider.as_str(),
            "provider_event_id": event.provider_event_id,
            "status": event.status.as_str(),
            "attempts": event.attempts,
            "received_at_ms": event.received_at_ms,
            "next_retry_at_ms": event.next_retry_at_ms,
            "deliver_by_ms": event.deliver_by_ms,
            "traceparent": event.traceparent,
            "trace_id": event.traceparent.as_deref().and_then(|value| value.split('-').nth(1)),
            "headers": event.original_headers.iter()
                .map(|(name, value)| {
                    let shown = if is_secret_header(name, signature_header) {
                        mask(value)
                    } else {
                        value.clone()
                    };
                    json!([name, shown])
                })
                .collect::<Vec<_>>(),
            "body": body,
            "delivery_attempts": attempts.iter().map(|attempt| json!({
                "attempt": attempt.attempt,
                "started_at_ms": attempt.started_at_ms,
                "finished_at_ms": attempt.finished_at_ms,
                "latency_ms": attempt.latency_ms,
                "outcome": attempt.outcome,
                "status_code": attempt.status_code,
                "error": attempt.error,
            })).collect::<Vec<_>>(),
            "replays": audits.iter().map(|audit| json!({
                "actor": audit.actor,
                "requested_at_ms": audit.requested_at_ms,
            })).collect::<Vec<_>>(),
        }),
    )
}

/// `POST /api/events/:id/replay`
pub async fn replay_event(
    ctx: RequestContext,
    FromServices(admins): FromServices<AdminTokens>,
    FromServices(sessions): FromServices<Sessions>,
    FromServices(storage): FromServices<Storage>,
    FromServices(live): FromServices<LiveFeed>,
) -> WebResult<WebResponse> {
    let caller = authorized!(ctx, admins, sessions);
    let Some(id) = ctx.param("id") else {
        return Ok(Results::not_found("event not found"));
    };
    let id = EventId::from_raw(id.to_owned());

    match storage
        .request_replay(&id, &caller.actor, crate::unix_now_ms())
        .await
    {
        Ok(audit) => {
            tracing::info!(
                event_id = id.as_str(),
                actor = caller.actor.as_str(),
                "replay requested"
            );
            live.replayed(id.as_str(), &caller.actor);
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
        Err(error) => Ok(storage_error(&error)),
    }
}

#[derive(Deserialize, Default)]
pub struct ReplayDead {
    /// Only this provider's DLQ; all providers when absent.
    provider: Option<String>,
}

/// `POST /api/dlq/replay` `{ "provider": "mengantar" }`: requeue the DLQ.
pub async fn replay_dead(
    ctx: RequestContext,
    FromServices(admins): FromServices<AdminTokens>,
    FromServices(sessions): FromServices<Sessions>,
    FromServices(storage): FromServices<Storage>,
    FromServices(live): FromServices<LiveFeed>,
    FromBody(body): FromBody<ReplayDead>,
) -> WebResult<WebResponse> {
    let caller = authorized!(ctx, admins, sessions);
    let provider = non_empty(body.provider);

    match storage
        .replay_dead(provider.as_deref(), &caller.actor, crate::unix_now_ms())
        .await
    {
        Ok(requeued) => {
            tracing::info!(
                provider = provider.as_deref().unwrap_or("*"),
                actor = caller.actor.as_str(),
                requeued,
                "DLQ replay requested"
            );
            live.dlq_replayed(provider.as_deref(), requeued);
            Results::json(StatusCode::OK, &json!({ "requeued": requeued }))
        }
        Err(error) => Ok(storage_error(&error)),
    }
}

fn summary_json(event: &EventSummary) -> Value {
    json!({
        "id": event.id.as_str(),
        "provider": event.provider,
        "status": event.status.as_str(),
        "attempts": event.attempts,
        "received_at_ms": event.received_at_ms,
        "updated_at_ms": event.updated_at_ms,
        "next_retry_at_ms": event.next_retry_at_ms,
        "body_bytes": event.body_bytes,
        "last_status_code": event.last_status_code,
        "last_error": event.last_error,
    })
}

/// Headers that carry credentials or signatures, shown masked: the
/// provider's own signature header and anything that looks like one.
fn is_secret_header(name: &str, signature_header: Option<&str>) -> bool {
    let name = name.to_ascii_lowercase();
    signature_header.is_some_and(|header| header.eq_ignore_ascii_case(&name))
        || matches!(
            name.as_str(),
            "authorization" | "proxy-authorization" | "cookie" | "x-api-key" | "api-key"
        )
        || ["signature", "token", "secret", "password", "apikey"]
            .iter()
            .any(|part| name.contains(part))
}

/// The first four characters and the length: enough to tell two values apart
/// in an investigation, not enough to reuse.
fn mask(value: &str) -> String {
    let count = value.chars().count();
    if count <= 8 {
        return format!("•••• ({count} chars)");
    }
    let head: String = value.chars().take(4).collect();
    format!("{head}•••• ({count} chars)")
}

fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn bad_request(detail: &str) -> WebResponse {
    Results::problem(StatusCode::BAD_REQUEST, "Bad Request", detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_signatures_and_credentials() {
        for name in [
            "x-sig",
            "X-Sig",
            "authorization",
            "x-shopee-signature",
            "x-callback-token",
            "x-api-key",
            "x-webhook-secret",
        ] {
            assert!(is_secret_header(name, Some("x-sig")), "{name}");
        }
        for name in ["content-type", "x-timestamp", "x-environment", "user-agent"] {
            assert!(!is_secret_header(name, Some("x-sig")), "{name}");
        }
    }

    #[test]
    fn mask_keeps_a_prefix_and_the_length() {
        assert_eq!(mask("7ee05bc4ef1bb42387ea"), "7ee0•••• (20 chars)");
        assert_eq!(mask("short"), "•••• (5 chars)");
        assert!(!mask("Bearer abcdefghijklmnop").contains("abcdefgh"));
    }
}
