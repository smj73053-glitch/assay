import { useCallback, useEffect, useState } from 'react';
import { useAuth } from '../lib/auth';
import { ErrorBox, PageHead, SectionHead, EmptyState, Skeleton } from '../components/ui';
import { timeAgo } from '../lib/format';

export function AdminPage() {
  const { token } = useAuth();
  const [tokens, setTokens] = useState<any[]>([]);
  const [err, setErr] = useState<string | null>(null);
  const [ok, setOk] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [newName, setNewName] = useState('');

  const load = useCallback(() => {
    if (!token) return;
    setLoading(true);
    fetch('/api/tokens', { headers: { Authorization: `Bearer ${token}` }, credentials: 'same-origin', cache: 'no-store' })
      .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
      .then((d) => setTokens(d.tokens || []))
      .catch((e) => setErr(e === 401 ? 'Session expired. Please sign in again.' : 'Could not load tokens.'))
      .finally(() => setLoading(false));
  }, [token]);

  useEffect(() => { load(); }, [token, load]);

  async function createToken(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    if (!newName.trim()) return;
    const res = await fetch('/api/tokens', {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      credentials: 'same-origin',
      body: JSON.stringify({ name: newName.trim() }),
    });
    if (!res.ok) {
      const j = await res.json().catch(() => ({}));
      setErr(j.message || `Token creation failed (HTTP ${res.status}).`);
      return;
    }
    const j = await res.json();
    setOk(`Token created: ${j.token}`);
    setTokens([...tokens, { ...j, id: j.id }]);
    setNewName('');
    setTimeout(() => setOk(null), 5000);
  }

  async function revoke(id: string) {
    if (!window.confirm('Revoke this API token?')) return;
    const res = await fetch(`/api/tokens/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${token}` },
      credentials: 'same-origin',
    });
    if (!res.ok) {
      setErr('Revoke failed.');
      return;
    }
    setTokens(tokens.filter((t) => t.id !== id));
    setOk('Token revoked.');
    setTimeout(() => setOk(null), 4000);
  }

  return (
    <div className="fade-in">
      <PageHead kicker="Section 8 · Tokens" title="API tokens" lede="Create bearer tokens for CI/CD and scripts. Tokens are shown exactly once; store them securely. Revoke when no longer needed." />
      {err && <ErrorBox message={err} />}
      <div className="card card-flush" style={{ marginBottom: 16 }}>
        <div className="card-pad">
          <form onSubmit={createToken} style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <div className="field" style={{ margin: 0, minWidth: 220 }}>
              <label>New token name</label>
              <input className="input" value={newName} onChange={(e) => setNewName(e.target.value)} placeholder="e.g. ci-deploy" required />
            </div>
            <button className="btn" type="submit">Create token</button>
          </form>
          {ok && <div className="form-ok" style={{ marginTop: 10 }}>{ok}</div>}
        </div>
      </div>
      <SectionHead num="8.1" title="Active tokens" note="Raw token values are not stored and cannot be retrieved again." />
      <div className="card card-flush table-wrap">
        {loading ? <Skeleton h={140} style={{ width: '100%' }} /> : tokens.length ? (
          <table className="data">
            <thead>
              <tr>
                <th>ID</th>
                <th style={{ width: 170 }}>Name</th>
                <th style={{ width: 110 }}>User</th>
                <th>Created</th>
                <th style={{ width: 140 }} />
              </tr>
            </thead>
            <tbody>
              {tokens.map((t: any) => (
                <tr key={t.id}>
                  <td><div className="cell-main cell-mono">{t.id}</div></td>
                  <td><div className="cell-main">{t.name}</div></td>
                  <td><div className="cell-sub">{t.user_id}</div></td>
                  <td><span className="tiny muted mono">{timeAgo(t.created_at)}</span></td>
                  <td style={{ textAlign: 'right' }}>
                    <button className="btn btn-danger btn-sm" onClick={() => revoke(t.id)}>Revoke</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <EmptyState title="No API tokens" text="Create a token to authenticate CI/CD and scripts against the API." />
        )}
      </div>
    </div>
  );
}
