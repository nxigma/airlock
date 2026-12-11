import { useState, type FormEvent } from 'react';
import { api, ApiError } from '../api';

export function Login({ onSignedIn }: { onSignedIn: (actor: string) => void }) {
  const [token, setToken] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const { actor } = await api.signIn(token);
      setToken('');
      onSignedIn(actor);
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 404
          ? 'The admin API is disabled: no Admin:Tokens are configured.'
          : err instanceof ApiError && err.status === 401
            ? 'Unknown token.'
            : 'Could not sign in.',
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="center">
      <form className="card login" onSubmit={submit}>
        <h1>
          airlock<span>relay</span>
        </h1>
        <label htmlFor="token">Admin token</label>
        <input
          id="token"
          type="password"
          autoComplete="current-password"
          autoFocus
          value={token}
          onChange={(event) => setToken(event.target.value)}
        />
        <p className="muted small">
          The value of <code>Admin__Tokens__&lt;name&gt;</code>. Sessions last 12 hours and end when
          the relay restarts.
        </p>
        {error && <p className="error">{error}</p>}
        <button className="primary" disabled={busy || token.trim() === ''}>
          {busy ? 'Signing in…' : 'Sign in'}
        </button>
      </form>
    </div>
  );
}
