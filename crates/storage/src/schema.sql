CREATE TABLE IF NOT EXISTS webhook_events (
    id                TEXT PRIMARY KEY NOT NULL,
    provider          TEXT NOT NULL,
    provider_event_id TEXT,
    dedup_value       TEXT NOT NULL,
    raw_body          BLOB NOT NULL,
    received_at_ms    INTEGER NOT NULL,
    status            TEXT NOT NULL,
    attempts          INTEGER NOT NULL DEFAULT 0,
    next_retry_at_ms  INTEGER,
    deliver_by_ms     INTEGER NOT NULL,
    updated_at_ms     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_webhook_events_retry_due
    ON webhook_events (next_retry_at_ms)
    WHERE status = 'RETRYING';

CREATE INDEX IF NOT EXISTS idx_webhook_events_pending
    ON webhook_events (received_at_ms)
    WHERE status = 'PENDING';

CREATE TABLE IF NOT EXISTS idempotency_keys (
    provider      TEXT NOT NULL,
    key           TEXT NOT NULL,
    event_id      TEXT NOT NULL REFERENCES webhook_events (id) ON DELETE CASCADE,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (provider, key)
);

CREATE TABLE IF NOT EXISTS delivery_logs (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id       TEXT NOT NULL REFERENCES webhook_events (id) ON DELETE CASCADE,
    attempt        INTEGER NOT NULL,
    started_at_ms  INTEGER NOT NULL,
    finished_at_ms INTEGER NOT NULL,
    latency_ms     INTEGER NOT NULL,
    outcome        TEXT NOT NULL,
    status_code    INTEGER,
    error          TEXT
);

CREATE INDEX IF NOT EXISTS idx_delivery_logs_event
    ON delivery_logs (event_id);

CREATE TABLE IF NOT EXISTS replay_audits (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id        TEXT NOT NULL REFERENCES webhook_events (id) ON DELETE CASCADE,
    actor           TEXT NOT NULL,
    requested_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_replay_audits_event
    ON replay_audits (event_id);
