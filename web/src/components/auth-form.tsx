import { useState } from 'react';
import { ErrorBox } from '../components/ui';

export function SignInForm() {
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function signIn(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    const fd = new FormData(e.currentTarget);
    const username = String(fd.get('username') || '').trim();
    const password = String(fd.get('password') || '');
    if (!username || !password) {
      setError('Username and password are required.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({ username, password }),
      });
      if (!res.ok) {
        const msg = (await res.json().catch(() => ({})) as { error?: string; message?: string }).message || 'Invalid credentials.';
        setError(msg);
        return;
      }
      window.location.reload();
    } catch {
      setError('Cannot reach the Assay server.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form onSubmit={signIn} className="card" style={{ width: '100%', maxWidth: 380 }}>
      <div className="card-head">
        <div className="card-title">Sign in to Assay</div>
        {error && <ErrorBox message={error} />}
      </div>
      <div className="card-pad">
        <div className="field">
          <label htmlFor="username">Username</label>
          <input id="username" name="username" className="input" autoFocus required />
        </div>
        <div className="field">
          <label htmlFor="password">Password</label>
          <input id="password" name="password" type="password" className="input" minLength={12} required />
        </div>
        <button className="btn btn-block" disabled={submitting}>
          {submitting ? <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}><span className="spinner" /> signing in</span> : 'Sign in'}
        </button>
      </div>
    </form>
  );
}

export function SetupForm() {
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function setup(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    const fd = new FormData(e.currentTarget);
    const username = String(fd.get('username') || '').trim();
    const password = String(fd.get('password') || '');
    if (!username || !password) {
      setError('Username and password are required.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await fetch('/api/auth/setup', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({ username, password }),
      });
      if (!res.ok) {
        const msg = (await res.json().catch(() => ({})) as { error?: string; message?: string }).message || 'Setup failed.';
        setError(msg);
        return;
      }
      window.location.reload();
    } catch {
      setError('Cannot reach the Assay server.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form onSubmit={setup} className="card" style={{ width: '100%', maxWidth: 420 }}>
      <div className="card-head">
        <div className="card-title">Create administrator account</div>
        {error && <ErrorBox message={error} />}
      </div>
      <div className="card-pad">
        <div className="field">
          <label htmlFor="username">Administrator username</label>
          <input id="username" name="username" className="input" placeholder="admin" required />
        </div>
        <div className="field">
          <label htmlFor="password">Administrator password</label>
          <input id="password" name="password" type="password" className="input" minLength={12} required />
        </div>
        <div className="auth-rules">
          Password rules: at least 12 characters, no common dictionary words, no long runs of repeated characters, not purely numeric, not keyboard patterns.
        </div>
        <button className="btn btn-block" disabled={submitting}>
          {submitting ? 'Creating account…' : 'Create account'}
        </button>
      </div>
    </form>
  );
}

export function SignOutButton({ onSignOut }: { onSignOut: () => void }) {
  return (
    <button className="btn btn-secondary btn-sm" onClick={onSignOut} style={{ marginTop: 10 }}>
      Sign out
    </button>
  );
}
