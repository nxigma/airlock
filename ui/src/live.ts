// One shared EventSource on /api/stream. Pages subscribe to messages; the
// header shows the connection state. After a reconnect, subscribers get a
// `resync` message, because anything sent while disconnected was missed.

import { useEffect, useRef, useState } from 'react';
import { api, type EventSummary, type Status } from './api';

export type LiveMessage =
  | { kind: 'ingested'; data: EventSummary }
  | {
      kind: 'attempt';
      data: {
        id: string;
        provider: string;
        status: Status;
        attempts: number;
        last_status_code: number | null;
        last_error: string | null;
        next_retry_at_ms: number | null;
      };
    }
  | { kind: 'replayed'; data: { id: string; status: Status; attempts: number; actor: string } }
  | { kind: 'dlq_replayed'; data: { provider: string | null; requeued: number } }
  | { kind: 'purged'; data: { delivered: number; dead: number } }
  | { kind: 'resync' };

export type LiveState = 'connecting' | 'live' | 'offline';

const KINDS = ['ingested', 'attempt', 'replayed', 'dlq_replayed', 'purged'] as const;

type Listener = (message: LiveMessage) => void;
const listeners = new Set<Listener>();
const stateListeners = new Set<(state: LiveState) => void>();
let source: EventSource | null = null;
let state: LiveState = 'offline';
let wasOpen = false;

function setState(next: LiveState) {
  state = next;
  stateListeners.forEach((listener) => listener(next));
}

function emit(message: LiveMessage) {
  listeners.forEach((listener) => listener(message));
}

export function startLive() {
  if (source) return;
  setState('connecting');
  source = new EventSource('/api/stream');
  source.onopen = () => {
    setState('live');
    if (wasOpen) emit({ kind: 'resync' });
    wasOpen = true;
  };
  // EventSource reconnects by itself; until then, show it.
  source.onerror = () => {
    if (source?.readyState !== EventSource.CLOSED) {
      setState('connecting');
      return;
    }
    // Closed for good: the server refused the stream, usually because the
    // session ended (a relay restart). Asking for the session signs out on
    // 401 (any API call but /api/session does); otherwise try again shortly.
    setState('offline');
    source = null;
    api
      .overview()
      .then(() => window.setTimeout(() => !source && startLive(), 5_000))
      .catch(() => {});
  };
  for (const kind of KINDS) {
    source.addEventListener(kind, (event) => {
      try {
        emit({ kind, data: JSON.parse((event as MessageEvent).data) } as LiveMessage);
      } catch {
        // Ignore a malformed message.
      }
    });
  }
}

export function stopLive() {
  source?.close();
  source = null;
  wasOpen = false;
  setState('offline');
}

/** Call `handler` for every live message while mounted. */
export function useLive(handler: Listener) {
  const ref = useRef(handler);
  ref.current = handler;
  useEffect(() => {
    const listener: Listener = (message) => ref.current(message);
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }, []);
}

export function useLiveState(): LiveState {
  const [current, setCurrent] = useState(state);
  useEffect(() => {
    stateListeners.add(setCurrent);
    setCurrent(state);
    return () => {
      stateListeners.delete(setCurrent);
    };
  }, []);
  return current;
}

/** Debounce `fn` so a burst of messages triggers one reload. */
export function useDebounced(fn: () => void, ms: number): () => void {
  const ref = useRef(fn);
  ref.current = fn;
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  return useRef(() => {
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => ref.current(), ms);
  }).current;
}
