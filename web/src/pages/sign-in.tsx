import { useState } from 'react';
import { PageHead } from '../components/ui';

export function SignInPage() {
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function signIn(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const fd = new FormData(e.currentTarget as HTMLFormElement);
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
    <div className="page page-narrow" style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column', justifyContent: 'center', padding: '0 28px' }}>
      <PageHead kicker="Sign in" title="Assay" lede="Sign in to your Assay administrator or reviewer account." />
      <form onSubmit={signIn} className="card" style={{ width: '100%', maxWidth: 380 }}>
        <div className="card-head">
          <div className="card-title">Sign in to Assay</div>
          {error && <div className="form-error">{error}</div>}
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
    </div>
  );
}
