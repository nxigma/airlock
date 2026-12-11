import { useCallback, useState } from 'react';
import { api, STATUSES, type Overview } from '../api';
import { formatAge, href, StatusBadge, usePolling } from '../util';
import { useDebounced, useLive } from '../live';

export function OverviewPage() {
  const [data, setData] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    api
      .overview()
      .then((overview) => {
        setData(overview);
        setError(null);
      })
      .catch((err: Error) => setError(err.message));
  }, []);
  // Live messages trigger a reload; the slow poll keeps the ages current.
  usePolling(load, 30_000, []);
  const reload = useDebounced(load, 400);
  useLive(reload);

  if (!data) return <p className="muted">{error ?? 'Loading…'}</p>;

  const { queue } = data;
  const oldest = queue.oldest_pending_at_ms;
  const providers = Array.from(
    new Set([...data.providers, ...data.counts.map((count) => count.provider)]),
  ).sort();
  const count = (provider: string, status: string) =>
    data.counts.find((c) => c.provider === provider && c.status === status)?.count ?? 0;

  return (
    <>
      <div className="page-head">
        <h2>Overview</h2>
        <span className="muted small">
          v{data.version}{error ? ` · ${error}` : ''}
        </span>
      </div>

      <div className="cards">
        <Stat label="Undelivered" value={queue.depth} href={href('/events')} />
        <Stat
          label="Retrying"
          value={queue.retrying}
          tone={queue.retrying > 0 ? 'warn' : undefined}
          href={href('/events', { status: 'RETRYING' })}
        />
        <Stat
          label="Dead-letter queue"
          value={queue.dead}
          tone={queue.dead > 0 ? 'bad' : 'good'}
          href={href('/events', { status: 'DEAD' })}
        />
        <Stat
          label="Oldest undelivered"
          value={oldest == null ? '—' : formatAge(oldest, data.now_ms)}
          tone={oldest != null && data.now_ms - oldest > 30 * 60_000 ? 'bad' : undefined}
        />
      </div>

      <section className="card">
        <h3>Events by provider</h3>
        {providers.length === 0 ? (
          <p className="muted">No providers configured.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Provider</th>
                {STATUSES.map((status) => (
                  <th key={status} className="num">
                    <StatusBadge status={status} />
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {providers.map((provider) => (
                <tr key={provider}>
                  <td>
                    <a href={href('/events', { provider })}>{provider}</a>
                  </td>
                  {STATUSES.map((status) => {
                    const n = count(provider, status);
                    return (
                      <td key={status} className="num">
                        {n === 0 ? (
                          <span className="muted">0</span>
                        ) : (
                          <a href={href('/events', { provider, status })}>{n}</a>
                        )}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}

function Stat(props: {
  label: string;
  value: number | string;
  tone?: 'good' | 'warn' | 'bad';
  href?: string;
}) {
  const body = (
    <>
      <div className="stat-label">{props.label}</div>
      <div className="stat-value">{props.value}</div>
    </>
  );
  const className = `card stat ${props.tone ? `stat-${props.tone}` : ''}`;
  return props.href ? (
    <a className={className} href={props.href}>
      {body}
    </a>
  ) : (
    <div className={className}>{body}</div>
  );
}
