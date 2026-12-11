import { useCallback, useEffect, useState } from 'react';
import { api, ApiError, type EventDetail } from '../api';
import { formatRelative, formatTime, href, StatusBadge } from '../util';
import { useDebounced, useLive } from '../live';

export function EventPage({ id }: { id: string }) {
  const [event, setEvent] = useState<EventDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(() => {
    api
      .event(id)
      .then((detail) => {
        setEvent(detail);
        setError(null);
      })
      .catch((err: Error) =>
        setError(err instanceof ApiError && err.status === 404 ? 'Event not found.' : err.message),
      );
  }, [id]);

  useEffect(() => {
    setEvent(null);
    setNotice(null);
    load();
  }, [load]);

  const reload = useDebounced(load, 250);
  useLive((message) => {
    if (message.kind === 'resync' || message.kind === 'dlq_replayed') reload();
    else if ((message.kind === 'attempt' || message.kind === 'replayed') && message.data.id === id) {
      reload();
    } else if (message.kind === 'purged') reload();
  });

  async function replay() {
    if (!window.confirm('Requeue this event for delivery?')) return;
    try {
      await api.replay(id);
      setNotice('Requeued. The worker delivers it within a few seconds.');
      load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  if (!event) {
    return (
      <>
        <p>
          <a href={href('/events')}>← Events</a>
        </p>
        <p className={error ? 'error' : 'muted'}>{error ?? 'Loading…'}</p>
      </>
    );
  }

  return (
    <>
      <p>
        <a href={href('/events', { provider: event.provider })}>← {event.provider} events</a>
      </p>
      <div className="page-head">
        <h2 className="mono">{event.id}</h2>
        <div className="actions">
          <button onClick={load}>Refresh</button>
          <button className="primary" onClick={replay} disabled={event.status === 'DELIVERING'}>
            Replay
          </button>
        </div>
      </div>
      {notice && <p className="notice">{notice}</p>}
      {error && <p className="error">{error}</p>}

      <section className="card">
        <dl className="meta">
          <dt>Status</dt>
          <dd>
            <StatusBadge status={event.status} />
          </dd>
          <dt>Provider</dt>
          <dd>{event.provider}</dd>
          <dt>Received</dt>
          <dd>
            {formatTime(event.received_at_ms)}{' '}
            <span className="muted">({formatRelative(event.received_at_ms)})</span>
          </dd>
          <dt>Attempts</dt>
          <dd>{event.attempts}</dd>
          {event.next_retry_at_ms != null && (
            <>
              <dt>Next retry</dt>
              <dd>
                {formatTime(event.next_retry_at_ms)}{' '}
                <span className="muted">({formatRelative(event.next_retry_at_ms)})</span>
              </dd>
            </>
          )}
          <dt>Deliver by</dt>
          <dd>{formatTime(event.deliver_by_ms)}</dd>
          {event.provider_event_id && (
            <>
              <dt>Provider event id</dt>
              <dd className="mono">{event.provider_event_id}</dd>
            </>
          )}
          <dt>Trace id</dt>
          <dd className="mono">{event.trace_id ?? '—'}</dd>
        </dl>
      </section>

      <section className="card">
        <h3>Delivery attempts</h3>
        {event.delivery_attempts.length === 0 ? (
          <p className="muted">Not attempted yet.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th className="num">#</th>
                <th>Started</th>
                <th>Outcome</th>
                <th>Result</th>
                <th className="num">Latency</th>
              </tr>
            </thead>
            <tbody>
              {event.delivery_attempts.map((attempt, index) => (
                <tr key={index}>
                  <td className="num">{attempt.attempt}</td>
                  <td>{formatTime(attempt.started_at_ms)}</td>
                  <td>
                    <span className={`outcome outcome-${attempt.outcome.toLowerCase()}`}>
                      {attempt.outcome}
                    </span>
                  </td>
                  <td className="wrap">
                    {attempt.status_code != null ? <code>HTTP {attempt.status_code}</code> : null}
                    {attempt.error ? <span className="muted"> {attempt.error}</span> : null}
                  </td>
                  <td className="num">{attempt.latency_ms} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {event.replays.length > 0 && (
        <section className="card">
          <h3>Replays</h3>
          <ul className="plain">
            {event.replays.map((replay, index) => (
              <li key={index}>
                {formatTime(replay.requested_at_ms)} by <strong>{replay.actor}</strong>
              </li>
            ))}
          </ul>
        </section>
      )}

      <section className="card">
        <h3>Body</h3>
        <Body body={event.body} />
      </section>

      <section className="card">
        <h3>Provider headers</h3>
        <table className="kv">
          <tbody>
            {event.headers.map(([name, value], index) => (
              <tr key={index}>
                <th className="mono">{name}</th>
                <td className="mono wrap">{value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </>
  );
}

function Body({ body }: { body: EventDetail['body'] }) {
  if (body.encoding === 'base64') {
    return (
      <>
        <p className="muted small">Binary body, shown as base64.</p>
        <pre>{body.data}</pre>
      </>
    );
  }
  let text = body.data;
  try {
    text = JSON.stringify(JSON.parse(body.data), null, 2);
  } catch {
    // Not JSON: show as is.
  }
  return <pre>{text}</pre>;
}
