# 0001 — Adopt Standard Webhooks for Re-signing to the ERP

- **Status:** Accepted
- **Date:** 2026-12-09
- **Related:** [`../REQUIREMENT.md`](../REQUIREMENT.md) §"Core solution: verify at the relay, re-sign to the ERP"
- **Reference:** [rootless-sec/relaygate](https://github.com/rootless-sec/relaygate)

## Context

The relay verifies the provider signature on ingress, then re-signs its own envelope to the ERP. `delivery_ts` is always taken from the time of the current delivery, so retries and replays never hit the provider's 5-minute age limit.

`REQUIREMENT.md` originally specified a home-grown format:

```
X-Relay-Timestamp: <delivery_ts>
X-Relay-Event-Id:  <event_id>
X-Relay-Signature: v1=<hex(HMAC_SHA256(relay_secret, "v1:{delivery_ts}.{event_id}.{raw_body}"))>
```

The reference repo (`rootless-sec/relaygate`) already sends [Standard Webhooks](https://www.standardwebhooks.com/)-style headers. The structure is essentially the same as our design, so it is better to follow an established specification than to keep a custom format.

## Decision

Re-signing to the ERP uses the **Standard Webhooks** format:

```
webhook-id:        <event_id>
webhook-timestamp: <delivery_ts>
webhook-signature: v1,<base64(HMAC_SHA256(relay_secret, "{id}.{ts}.{body}"))>
```

Binding details:

- **Secret rotation** follows the spec: multiple signatures are space-separated in a single `webhook-signature` header, so the ERP can accept the active and the previous secret at the same time.
- **The 5-minute limit** is validated only against `webhook-timestamp` (`delivery_ts`), not against the age of the original event.
- **The ERP verifier** uses the official `standardwebhooks` library (TypeScript); `RelaySignatureVerifier` does not need to be written from scratch.
- **Original provider headers** are still forwarded as `X-Relay-Original-*` for audit.
- **Cross-language test vectors** are kept with the code: the Rust implementation in the relay and the TypeScript implementation in the ERP must produce identical signatures for the same input.

## Consequences

**Positive**

- Uses an open standard with an official library and well-defined rotation semantics.
- Reduces custom code in the ERP; only a thin layer over the library remains.
- Cross-language test vectors make compatibility provable.

**Negative / cost**

- `REQUIREMENT.md` must be updated: the `X-Relay-Signature` section is replaced by the three `webhook-*` headers.
- A `standardwebhooks` dependency is added to the ERP.

**Unchanged**

- Secrets are still stored **outside the database** and are not part of backups.
- Signature comparison remains constant-time (handled by the library).

## Rejected alternatives

- **Home-grown `v1=<hex(...)>` format.** Rejected: the verifier and rotation logic would have to be written and maintained in-house, with no shared library ecosystem or test vectors.
- **Copying `rootless-sec/relaygate` wholesale.** Rejected because several of its choices conflict with `REQUIREMENT.md` (see below).

## Deliberately not copied from relaygate

| Relaygate | Ours |
| --- | --- |
| `synchronous=NORMAL` | `synchronous=FULL` |
| Provider secret in the DB (`endpoints.secret_key`) | Secret outside the DB, excluded from backups |
| DLQ based on attempt count (`max_attempts=5`), 4xx retried | 4xx is permanent and goes straight to the DLQ; the limit is total time (24 hours) |
| Dedup only when an idempotency key exists | Fallback to `sha256(raw_body)` |
| Replay does not record the actor | Mandatory `actor` column |
| No Mengantar/Shopee handling (including the URL in the signature) | This is precisely our core problem |
| Full user/session + email OTP | Overkill for a handful of admins |

Ignored entirely: WebSocket tunnel agent, fan-out, mailer/notifier, canonical envelope, and landing page.
