import { StrictMode, useCallback, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { api, setSignedOutListener } from './api';
import { Login } from './pages/Login';
import { OverviewPage } from './pages/Overview';
import { EventsPage } from './pages/Events';
import { EventPage } from './pages/Event';
import { href, useRoute } from './util';
import { startLive, stopLive, useLiveState } from './live';
import './style.css';

type Session = { state: 'loading' } | { state: 'out' } | { state: 'in'; actor: string };

function App() {
  const [session, setSession] = useState<Session>({ state: 'loading' });
  const route = useRoute();

  useEffect(() => {
    setSignedOutListener(() => setSession({ state: 'out' }));
    api
      .session()
      .then(({ actor }) => setSession({ state: 'in', actor }))
      .catch(() => setSession({ state: 'out' }));
  }, []);

  const signOut = useCallback(async () => {
    await api.signOut().catch(() => {});
    setSession({ state: 'out' });
  }, []);

  useEffect(() => {
    if (session.state === 'in') startLive();
    else stopLive();
  }, [session.state]);

  if (session.state === 'loading') return <div className="center muted">Loading…</div>;
  if (session.state === 'out') {
    return <Login onSignedIn={(actor) => setSession({ state: 'in', actor })} />;
  }

  const eventId = route.path.match(/^\/events\/(.+)$/)?.[1];
  const section = eventId || route.path.startsWith('/events') ? 'events' : 'overview';
  const dlq = route.path === '/events' && route.params.get('status') === 'DEAD';

  return (
    <>
      <header className="topbar">
        <a className="brand" href={href('/')}>
          airlock<span>relay</span>
        </a>
        <nav>
          <a className={section === 'overview' ? 'active' : ''} href={href('/')}>
            Overview
          </a>
          <a className={section === 'events' && !dlq ? 'active' : ''} href={href('/events')}>
            Events
          </a>
          <a className={dlq ? 'active' : ''} href={href('/events', { status: 'DEAD' })}>
            DLQ
          </a>
        </nav>
        <div className="who">
          <LiveIndicator />
          <span className="muted">{session.actor}</span>
          <button className="link" onClick={signOut}>
            Sign out
          </button>
        </div>
      </header>
      <main>
        {eventId ? (
          <EventPage id={decodeURIComponent(eventId)} />
        ) : section === 'events' ? (
          <EventsPage params={route.params} />
        ) : (
          <OverviewPage />
        )}
      </main>
    </>
  );
}

function LiveIndicator() {
  const state = useLiveState();
  const label = state === 'live' ? 'Live' : state === 'connecting' ? 'Reconnecting…' : 'Offline';
  return (
    <span className={`live live-${state}`} title="Updates stream from the relay as they happen">
      <span className="dot" />
      {label}
    </span>
  );
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
