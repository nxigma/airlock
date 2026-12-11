# airlock-relay

A self-hosted webhook relay that sits between webhook providers and your
backend. It verifies each provider's signature **on arrival**, stores the event
durably in SQLite, and delivers it to your backend re-signed with
[Standard Webhooks](https://www.standardwebhooks.com/). Delivery is retried
with backoff and failed events go to a dead-letter queue (DLQ).

> Status: early (phase 1). It runs end to end, but it has not been used in
> production yet. See [`docs/REQUIREMENT.md`](docs/REQUIREMENT.md) for the
> roadmap.

## Why

Provider signatures break as soon as a webhook passes through a queue:

- **Age limits.** A provider may sign a timestamp that the receiver must check,
  for example 5 minutes. If your backend is down longer than that, every
  retry and every replay from a DLQ is rejected.
- **URL-bound signatures.** Some providers sign the public callback URL. When
  a proxy forwards to an internal host or path, the receiver can no longer
  rebuild the signed URL.

airlock-relay checks the provider signature once, while the webhook is fresh,
and from then on signs its own envelope with a **delivery-time** timestamp.
Retries and replays are always fresh, and your backend verifies a single format
for every provider.

```
provider ──► airlock-relay ──────────────────────────► your backend
             1. verify provider signature             verifies webhook-signature
             2. store (SQLite, synchronous=FULL)      (Standard Webhooks library)
             3. reply 200 only after commit
             4. deliver, re-signed; retry / DLQ
```

## Features

- **Config-driven providers.** Describe how a provider signs (header, HMAC
  algorithm, encoding, signed-content template, timestamp) and it works with no
  code. Mengantar and Shopee are covered.
- **Durable queue.** SQLite with WAL and `synchronous=FULL`. The provider gets a
  2xx only after the commit. Events left in flight by a crash are picked up
  again on restart.
- **Deduplication** by `(provider, sha256(body))`.
- **Retries** with exponential backoff and jitter. The receiver's `Retry-After`
  is respected, and the total budget is 24 hours before an event goes to the
  DLQ.
- **Standard Webhooks re-signing** (`webhook-id`, `webhook-timestamp`,
  `webhook-signature`). The provider's original headers are forwarded as
  `X-Relay-Original-*` for audit.
- **Retention.** Events hold personal data, so delivered events are deleted
  after 30 days and DLQ events after 90, each configurable. Events still
  awaiting delivery are never deleted.
- **Admin UI** on the internal port: queue overview, events with filters,
  event detail (body, provider headers, every delivery attempt, replays), and
  replay of one event or a whole DLQ. Updates live over Server-Sent Events.
  Sign in with an admin token.
- **Replay** from the admin API. It needs a bearer token, and every replay is
  recorded with its actor.
- **Observability.** Prometheus metrics, health checks (`Degraded`/`Unhealthy`
  on backlog), and W3C trace propagation from ingress through delivery.
- **Two listeners.** A public one for ingress only, and an internal one for
  admin, metrics and health.
- **Small image.** A distroless container of about 50 MB, non-root, with a
  built-in healthcheck.

## Quick start (Docker)

```bash
git clone git@github.com:nxigma/airlock.git
cd airlock/deploy/docker

mkdir -p config
cp appsettings.Production.example.json config/appsettings.Production.json
cp .env.example .env

# Fill in .env (secrets) and config/appsettings.Production.json (providers,
# DeliveryUrl). Generate secrets with e.g. `openssl rand -hex 32`.
docker compose pull && docker compose up -d
```

The image is published to GHCR by CI:

| Tag | Follows |
| --- | ------- |
| `ghcr.io/nxigma/airlock:main` | The `main` branch |
| `ghcr.io/nxigma/airlock:1.2.3`, `:1.2`, `:latest` | Release tags `v1.2.3` |
| `ghcr.io/nxigma/airlock:sha-<short>` | One commit |

Pin a tag with `AIRLOCK_IMAGE=ghcr.io/nxigma/airlock:<tag>` in `.env`, or
build from the checkout with `docker compose up -d --build`.

Then point each provider's webhook at
`https://<your-domain>/webhooks/<provider>` through a TLS reverse proxy such as
Caddy.

| Port | Listener | Expose to |
| ---- | -------- | --------- |
| 8080 | Public: `POST /webhooks/:provider`, `GET /health/live` | The internet, through your TLS proxy |
| 9090 | Internal: admin API, `/metrics`, `/health*`, telemetry | A private network only (VPN, Tailscale, SSH tunnel) |

The compose file binds both ports to `127.0.0.1` on the host. **Never proxy
port 9090 publicly.** Events contain personal data, and the admin API can
re-deliver them.

The database lives in the `airlock-data` volume at `/data/airlock.db`.

## Configuration

Settings are layered. Each layer overrides the one before it:

1. `appsettings.json`, built into the image.
2. `appsettings.Production.json`, which you mount. The environment comes from
   `RUSTNX_ENVIRONMENT` and defaults to `Production`.
3. Environment variables, with `__` as the section separator, for example
   `Providers__shopee__Secret`.

Keep provider shapes in the JSON file and **secrets in environment variables**.
Secrets are never written to the database.

### Server

| Key | Default | Description |
| --- | ------- | ----------- |
| `Server:Host` / `Server:Port` | `127.0.0.1` / `8080` | Public listener. The image sets `0.0.0.0`. |
| `Admin:Host` / `Admin:Port` | `127.0.0.1` / `9090` | Internal listener. The image sets `0.0.0.0`. It must use a different port from the public listener. |
| `Relay:DatabasePath` | required | SQLite file. The image sets `/data/airlock.db`. |
| `Relay:WebhookSecret` | required | Standard Webhooks secret used to sign deliveries (`whsec_<base64>`). |
| `Relay:DeliveryUrl` | none | Default backend endpoint, for providers without their own `DeliveryUrl`. Redirects are **not** followed. Startup fails if any provider ends up with no URL. |
| `Relay:Retention:DeliveredDays` | `30` | Days a delivered event is kept after delivery, with its delivery logs. `0` keeps it forever. |
| `Relay:Retention:DeadDays` | `90` | Days a DLQ event is kept, so there is time to replay it. `0` keeps it forever. |
| `Admin:UiPath` | none | Directory of the built admin UI (`ui/dist`). The image sets `/app/ui`. Served only when admin tokens are configured. |
| `Admin:SecureCookie` | `true` | Marks the UI session cookie `Secure`. Browsers accept it on `https://` and on `http://localhost` (an SSH tunnel). Set `false` only to reach the UI over plain HTTP on another host, such as a Tailscale IP. |
| `Admin:Tokens:<actor>` | none | Bearer token for the admin API, at least 32 characters. The key is the name recorded in the audit log. With no tokens, the admin API is disabled. |

### Providers

Each provider is a section under `Providers`, keyed by the name that appears
in the URL (`/webhooks/<name>`). Names are lowercase ASCII letters, digits,
`-` and `_`.

| Key | Default | Description |
| --- | ------- | ----------- |
| `Secret` | required | HMAC key. Set it through an environment variable. |
| `DeliveryUrl` | `Relay:DeliveryUrl` | Where this provider's events are delivered, for example a different backend module per provider. |
| `SignatureHeader` | required | Header that carries the signature. |
| `SignedContent` | `{body}` | Template for what the provider signs. Placeholders: `{body}`, `{timestamp}`, `{public_url}`, `{provider}`. Everything else is literal text. |
| `Algorithm` | `sha256` | `sha256` or `sha512` (HMAC). |
| `Encoding` | `hex` | `hex` or `base64`. |
| `TimestampHeader` | none | Header with the send time. If set, the timestamp is required and checked. |
| `TimestampUnit` | `milliseconds` | `milliseconds` or `seconds`. |
| `MaxAgeSecs` | `300` | Allowed clock skew for the timestamp. A negative value disables the check. |
| `PublicUrl` | none | Exact public URL the provider calls. Required when the template uses `{public_url}`. It is taken from config and never from `X-Forwarded-*` headers. |

Example (secrets come from `.env`):

```json
{
  "Providers": {
    "mengantar": {
      "SignatureHeader": "x-signature",
      "TimestampHeader": "x-timestamp",
      "TimestampUnit": "milliseconds",
      "SignedContent": "{timestamp}.{body}",
      "DeliveryUrl": "http://erp.internal/api/v1/webhooks/mengantar"
    },
    "shopee": {
      "SignatureHeader": "authorization",
      "SignedContent": "{public_url}|{body}",
      "PublicUrl": "https://relay.example.com/webhooks/shopee",
      "DeliveryUrl": "http://erp.internal/api/v1/marketplace/webhooks/shopee"
    }
  }
}
```

```bash
Providers__mengantar__Secret=...
Providers__shopee__Secret=...
```

## Receiving deliveries in your backend

Each delivery is a `POST` to the provider's `DeliveryUrl` (or `Relay:DeliveryUrl`) with:

| Header | Value |
| ------ | ----- |
| `webhook-id` | Event id. It stays the same across retries and replays, so use it as an idempotency key. |
| `webhook-timestamp` | Delivery time in Unix seconds. It is fresh on every attempt. |
| `webhook-signature` | `v1,<base64(HMAC_SHA256(secret, "{id}.{timestamp}.{body}"))>` |
| `content-type` | The provider's original `Content-Type`. Falls back to `application/json`. |
| `traceparent` | W3C trace context that continues the ingress trace. |
| `x-relay-original-<name>` | The provider's original headers. Use them for audit only. |

The body is the provider's raw body, byte for byte.

Verify the envelope with any [Standard Webhooks library](https://github.com/standard-webhooks/standard-webhooks),
using the same secret as `Relay:WebhookSecret`. Only `webhook-signature` proves
the request came from the relay. The `x-relay-original-*` headers are not
covered by that signature.

How your response is handled:

| Response | Result |
| -------- | ------ |
| `2xx`, `409` | Delivered. Reply 2xx or 409 for duplicates you already processed. |
| `5xx`, `408`, `429`, timeout, connection error | Retried with backoff (and `Retry-After` when given) for up to 24 hours, then sent to the DLQ. |
| Any other `4xx`, `3xx` | Permanent failure. The event goes straight to the DLQ. |

Deliveries are concurrent and not ordered. Make your handlers idempotent and
tolerant of events arriving out of order.

## API

### Public listener

| Method | Path | Responses |
| ------ | ---- | --------- |
| `POST` | `/webhooks/:provider` | `200 {"event_id", "duplicate"}`; `400` missing signature or timestamp header; `401` invalid or expired signature; `404` unknown provider |
| `GET` | `/health/live` | `200` while the process is up |

### Internal listener

| Method | Path | Description |
| ------ | ---- | ----------- |
| `POST` | `/admin/events/:id/replay` | Puts the event back in the queue with a fresh 24h budget. Needs `Authorization: Bearer <token>`. Returns `200 {"event_id", "actor", "requested_at_ms"}`. |
| `GET` | `/metrics` | Prometheus metrics |
| `GET` | `/health` | All checks |
| `GET` | `/health/ready` | Whether the database is usable |
| `GET` | `/health/queue` | Backlog: `Degraded` after 5 minutes, `Unhealthy` after 30 minutes. Suitable for a plain HTTP monitor such as Uptime Kuma. |
| `GET` | `/health/live` | Liveness |
| `GET` | `/_rustnx/telemetry` | Live span stream (SSE), or a JSON snapshot with `?mode=snapshot` |

```bash
curl -X POST http://127.0.0.1:9090/admin/events/<event-id>/replay \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

### Admin UI and its API

Open `http://<internal-host>:9090/` (it redirects to `/ui/`) and sign in with
an `Admin:Tokens:<actor>` token. Over an SSH tunnel:
`ssh -L 9090:127.0.0.1:9090 <server>`, then `http://localhost:9090/`.

Signing in exchanges the token for a session cookie (`HttpOnly`,
`SameSite=Strict`, 12 hours). The cookie is signed with a key generated at
startup, so a restart signs everyone out. Removing a token from the
configuration ends its sessions too.

The UI uses these endpoints. Each needs the session cookie or
`Authorization: Bearer <token>`. With the cookie, requests that change state
must also send `X-Airlock-Request: 1` (CSRF protection).

| Method | Path | Description |
| ------ | ---- | ----------- |
| `POST` | `/api/session` | `{"token"}` → sets the session cookie |
| `GET` | `/api/session` | `{"actor"}` of the current session |
| `DELETE` | `/api/session` | Sign out |
| `GET` | `/api/overview` | Queue state, counts per provider and status, configured providers |
| `GET` | `/api/events` | `?status=&provider=&from_ms=&to_ms=&cursor=&limit=` (newest first, up to 200 per page). Returns `{"events", "next_cursor"}`. |
| `GET` | `/api/events/:id` | Body, provider headers, delivery attempts, replays, trace id |
| `POST` | `/api/events/:id/replay` | Requeue one event |
| `POST` | `/api/dlq/replay` | `{"provider"?}` → requeue the whole DLQ, or one provider's. Returns `{"requeued"}`. |
| `GET` | `/api/stream` | Server-Sent Events: `ingested`, `attempt`, `replayed`, `dlq_replayed`, `purged`. Ids, statuses and counts only, never bodies or headers. |

### Metrics

| Metric | Type |
| ------ | ---- |
| `airlock_ingest_total{provider,result}` (`accepted`, `duplicate`, `bad_signature`, `missing_header`, `error`) | counter |
| `airlock_deliveries_total{provider,outcome}` (`delivered`, `retry`, `dead`) | counter |
| `airlock_delivery_duration_seconds` | histogram |
| `airlock_queue_depth` | gauge |
| `airlock_dlq_depth` | gauge |
| `airlock_oldest_pending_age_seconds` | gauge (the main signal that the backlog is growing) |
| `airlock_purged_events_total{status}` (`delivered`, `dead`) | counter |
| `http_requests_total`, `http_requests_in_flight` | counter, gauge |

Suggested alerts are listed in [`docs/REQUIREMENT.md`](docs/REQUIREMENT.md#monitoring--alert).

## Operating notes

- **Run a single instance per database.** On startup, the worker assumes no
  other worker has deliveries in flight.
- **Backups.** Litestream replication is planned but not yet bundled. Until
  then, back up the volume, and make sure to include the `-wal` file.
- **Retention** runs at startup and then hourly, deleting in batches. Once an
  event is deleted, the same body from the provider is accepted again as new.
  SQLite reuses the freed pages; the file does not shrink, and should not be
  `VACUUM`ed while Litestream replicates it.
- **Secrets.** Rotating `Relay:WebhookSecret` means accepting both the old and
  the new secret in your backend for a while. Standard Webhooks verifiers accept
  several secrets.

## Development

Requires stable Rust (edition 2024). The workspace is managed with
[RustNX](https://crates.io/crates/rustnx).

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Run locally with apps/server/appsettings.json (development values only)
cd apps/server && cargo run

# Admin UI (Vite + React + TypeScript), with the relay running on :9090
cd ui && npm ci && npm run dev     # http://localhost:5173/ui/, proxies /api
npm run build                      # ui/dist, served with Admin__UiPath=ui/dist
```

### Crash test

`scripts/durability.py` starts the relay and a receiver, sends signed webhooks
concurrently, and kills the relay with `SIGKILL` at random moments: while
webhooks arrive, and while deliveries are in flight or waiting to be retried.
Like a provider, it resends every webhook that got no 200. It passes when
every webhook answered 200 was delivered with a valid signature and stored
exactly once, and the database passes `PRAGMA integrity_check`. It runs in CI
after changes on main and nightly (`.github/workflows/durability.yml`).

```bash
cargo build --release -p server
python3 scripts/durability.py --binary target/release/server --baseline 3000
```

`SIGKILL` shows that a crashed process loses nothing the OS accepted. Surviving
power loss also relies on `synchronous=FULL` and a disk that honours `fsync`.

| Path | Contents |
| ---- | -------- |
| `apps/server` | HTTP host: listeners, routes, admin auth and sessions, UI API, health, background services |
| `crates/domain` | Pure types and rules: events, statuses, retry policy, trace context |
| `crates/signing` | Provider verification (config-driven) and Standard Webhooks signing |
| `crates/storage` | SQLite queue, deduplication, migrations |
| `crates/delivery` | Delivery worker and HTTP sender |
| `ui` | Admin UI (Vite, React, TypeScript) |
| `deploy/docker` | Compose file and example configuration |
| `docs/` | Requirements and architecture decision records |
| `scripts/` | Crash test |

## License

[Apache License 2.0](LICENSE)
