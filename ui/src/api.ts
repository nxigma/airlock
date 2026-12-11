// Client for airlock-relay's /api, served from the same origin.

export type Status = 'PENDING' | 'DELIVERING' | 'RETRYING' | 'DELIVERED' | 'DEAD';
export const STATUSES: Status[] = ['PENDING', 'DELIVERING', 'RETRYING', 'DELIVERED', 'DEAD'];

export interface Overview {
  now_ms: number;
  version: string;
  queue: {
    pending: number;
    retrying: number;
    delivering: number;
    dead: number;
    depth: number;
    oldest_pending_at_ms: number | null;
  };
  counts: { provider: string; status: Status; count: number }[];
  providers: string[];
}

export interface EventSummary {
  id: string;
  provider: string;
  status: Status;
  attempts: number;
  received_at_ms: number;
  updated_at_ms: number;
  next_retry_at_ms: number | null;
  body_bytes: number;
  last_status_code: number | null;
  last_error: string | null;
}

export interface EventPage {
  events: EventSummary[];
  next_cursor: string | null;
}

export interface EventDetail {
  id: string;
  provider: string;
  provider_event_id: string | null;
  status: Status;
  attempts: number;
  received_at_ms: number;
  next_retry_at_ms: number | null;
  deliver_by_ms: number;
  traceparent: string | null;
  trace_id: string | null;
  headers: [string, string][];
  body: { encoding: 'utf8' | 'base64'; data: string };
  delivery_attempts: {
    attempt: number;
    started_at_ms: number;
    finished_at_ms: number;
    latency_ms: number;
    outcome: string;
    status_code: number | null;
    error: string | null;
  }[];
  replays: { actor: string; requested_at_ms: number }[];
}

export interface EventQuery {
  status?: string;
  provider?: string;
  from_ms?: number;
  cursor?: string;
  limit?: number;
}

/** Thrown for any non-2xx answer; `status` 401 means signed out. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

type Listener = () => void;
let onSignedOut: Listener = () => {};
/** Called whenever the API answers 401. */
export function setSignedOutListener(listener: Listener) {
  onSignedOut = listener;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { accept: 'application/json' };
  if (method !== 'GET') headers['x-airlock-request'] = '1';
  if (body !== undefined) headers['content-type'] = 'application/json';

  const response = await fetch(path, {
    method,
    headers,
    credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (response.status === 204) return undefined as T;

  const text = await response.text();
  const data = text ? JSON.parse(text) : undefined;
  if (!response.ok) {
    if (response.status === 401 && path !== '/api/session') onSignedOut();
    throw new ApiError(response.status, data?.detail ?? response.statusText);
  }
  return data as T;
}

function query(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== '') search.set(key, String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : '';
}

export const api = {
  session: () => request<{ actor: string }>('GET', '/api/session'),
  signIn: (token: string) =>
    request<{ actor: string; expires_at_ms: number }>('POST', '/api/session', { token }),
  signOut: () => request<void>('DELETE', '/api/session'),
  overview: () => request<Overview>('GET', '/api/overview'),
  events: (params: EventQuery) =>
    request<EventPage>('GET', `/api/events${query({ ...params })}`),
  event: (id: string) => request<EventDetail>('GET', `/api/events/${encodeURIComponent(id)}`),
  replay: (id: string) =>
    request<{ event_id: string }>('POST', `/api/events/${encodeURIComponent(id)}/replay`),
  replayDead: (provider?: string) =>
    request<{ requeued: number }>('POST', '/api/dlq/replay', provider ? { provider } : {}),
};
