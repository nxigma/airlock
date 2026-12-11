import { useCallback, useEffect, useState } from 'react';
import { api, STATUSES, type EventSummary } from '../api';
import { formatBytes, formatRelative, formatTime, href, navigate, StatusBadge } from '../util';
import { useDebounced, useLive } from '../live';

const RANGES: Record<string, number | undefined> = {
  '1h': 60 * 60_000,
  '24h': 24 * 60 * 60_000,
  '7d': 7 * 24 * 60 * 60_000,
  all: undefined,
};

export function EventsPage({ params }: { params: URLSearchParams }) {
  const status = params.get('status') ?? '';
  const provider = params.get('provider') ?? '';
  const range = params.get('range') ?? 'all';

  const [providers, setProviders] = useState<string[]>([]);
  const [events, setEvents] = useState<EventSummary[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    api
      .overview()
      .then((overview) => setProviders(overview.providers))
      .catch(() => {});
  }, []);

  const load = useCallback(
    async (after?: string) => {
      setLoading(true);
      setError(null);
      try {
        const window = RANGES[range];
        const page = await api.events({
          status: status || undefined,
          provider: provider || undefined,
          from_ms: window ? Date.now() - window : undefined,
          cursor: after,
          limit: 50,
        });
        setEvents((current) => (after ? [...current, ...page.events] : page.events));
        setCursor(page.next_cursor);
      } catch (err) {
        setError((err as Error).message);
      } finally {
        setLoading(false);
      }
    },
    [status, provider, range],
  );

  useEffect(() => {
    setNotice(null);
    load();
  }, [load]);

  // Live updates: new events appear on top, rows change status in place.
  // Anything that cannot be applied locally reloads the first page, but only
  // while no further pages are loaded, so "Load more" results are kept.
  const [fresh, setFresh] = useState<Set<string>>(new Set());
  const [, tick] = useState(0);
  useEffect(() => {
    const timer = window.setInterval(() => tick((n) => n + 1), 5_000);
    return () => window.clearInterval(timer);
  }, []);
  const reload = useDebounced(() => load(), 500);
  const firstPageOnly = events.length <= 50;
  const matches = (event: { provider: string; status: string }) =>
    (!provider || event.provider === provider) && (!status || event.status === status);

  useLive((message) => {
    switch (message.kind) {
      case 'ingested':
        if (!matches(message.data)) return;
        setEvents((current) =>
          current.some((e) => e.id === message.data.id) ? current : [message.data, ...current],
        );
        setFresh((current) => new Set(current).add(message.data.id));
        return;
      case 'attempt':
      case 'replayed': {
        const update = message.data;
        const patch: Partial<EventSummary> =
          message.kind === 'attempt'
            ? {
                status: message.data.status,
                attempts: message.data.attempts,
                last_status_code: message.data.last_status_code,
                last_error: message.data.last_error,
                next_retry_at_ms: message.data.next_retry_at_ms,
              }
            : { status: message.data.status, attempts: 0, next_retry_at_ms: null };
        if (events.some((event) => event.id === update.id)) {
          setEvents((current) =>
            current.map((event) => (event.id === update.id ? { ...event, ...patch } : event)),
          );
        } else if (status && update.status === status && firstPageOnly) {
          // Now matches this view (for example, a newly dead event on the
          // DLQ page) but is not in the list yet.
          reload();
        }
        return;
      }
      default:
        if (firstPageOnly) reload();
    }
  });

  const setFilter = (next: Record<string, string>) =>
    navigate('/events', { status, provider, range: range === 'all' ? undefined : range, ...next });

  async function replayDead() {
    const scope = provider ? `the ${provider} DLQ` : 'the whole DLQ';
    if (!window.confirm(`Requeue every event in ${scope} for delivery?`)) return;
    try {
      const { requeued } = await api.replayDead(provider || undefined);
      setNotice(`Requeued ${requeued} event${requeued === 1 ? '' : 's'}.`);
      load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <>
      <div className="page-head">
        <h2>{status === 'DEAD' ? 'Dead-letter queue' : 'Events'}</h2>
        {status === 'DEAD' && (
          <button className="danger" onClick={replayDead}>
            Replay {provider ? `${provider} ` : ''}DLQ
          </button>
        )}
      </div>

      <div className="filters">
        <select value={status} onChange={(e) => setFilter({ status: e.target.value })}>
          <option value="">All statuses</option>
          {STATUSES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <select value={provider} onChange={(e) => setFilter({ provider: e.target.value })}>
          <option value="">All providers</option>
          {providers.map((p) => (
            <option key={p} value={p}>
              {p}
            </option>
          ))}
        </select>
        <div className="segmented">
          {Object.keys(RANGES).map((key) => (
            <button
              key={key}
              className={key === range ? 'active' : ''}
              onClick={() => setFilter({ range: key === 'all' ? '' : key })}
            >
              {key}
            </button>
          ))}
        </div>
        <button onClick={() => load()} disabled={loading}>
          Refresh
        </button>
      </div>

      {notice && <p className="notice">{notice}</p>}
      {error && <p className="error">{error}</p>}

      <section className="card flush">
        <table className="events">
          <thead>
            <tr>
              <th>Received</th>
              <th>Provider</th>
              <th>Status</th>
              <th className="num">Attempts</th>
              <th>Last result</th>
              <th className="num">Body</th>
            </tr>
          </thead>
          <tbody>
            {events.map((event) => (
              <tr
                key={event.id}
                className={fresh.has(event.id) ? 'fresh' : undefined}
                onClick={() => navigate(`/events/${event.id}`)}
              >
                <td title={formatTime(event.received_at_ms)}>
                  <a href={href(`/events/${event.id}`)}>{formatRelative(event.received_at_ms)}</a>
                </td>
                <td>{event.provider}</td>
                <td>
                  <StatusBadge status={event.status} />
                  {event.status === 'RETRYING' && event.next_retry_at_ms && (
                    <span className="muted small"> next {formatRelative(event.next_retry_at_ms)}</span>
                  )}
                </td>
                <td className="num">{event.attempts}</td>
                <td className="truncate">
                  {event.last_status_code != null ? (
                    <code>HTTP {event.last_status_code}</code>
                  ) : event.last_error ? (
                    <span className="muted" title={event.last_error}>
                      {event.last_error}
                    </span>
                  ) : (
                    <span className="muted">—</span>
                  )}
                </td>
                <td className="num muted">{formatBytes(event.body_bytes)}</td>
              </tr>
            ))}
            {!loading && events.length === 0 && (
              <tr>
                <td colSpan={6} className="muted empty">
                  No events match.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </section>

      <div className="more">
        {cursor && (
          <button onClick={() => load(cursor)} disabled={loading}>
            {loading ? 'Loading…' : 'Load more'}
          </button>
        )}
        {loading && !cursor && <span className="muted">Loading…</span>}
      </div>
    </>
  );
}
