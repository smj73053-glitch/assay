import { useEffect, useState } from 'react';
import { useAuth } from '../lib/auth';
import { Stamp, ErrorBox, PageHead, EmptyState, Skeleton } from '../components/ui';
import { timeAgo } from '../lib/format';

export function ReleasesPage() {
  const { token } = useAuth();
  const [data, setData] = useState<any>(null);
  const [err, setErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [q, setQ] = useState('');

  useEffect(() => {
    if (!token) return;
    setLoading(true);
    fetch('/api/reviews?limit=200', { headers: { Authorization: `Bearer ${token}` }, credentials: 'same-origin', cache: 'no-store' })
      .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
      .then(setData)
      .catch((e) => setErr(e === 401 ? 'Session expired. Please sign in again.' : 'Could not load releases.'))
      .finally(() => setLoading(false));
  }, [token]);

  if (loading) return <Skeleton h={200} style={{ width: '100%' }} />;
  if (err) return <ErrorBox message={err} />;
  const reviews = (data?.reviews || [])
    .filter((r: any) => r.source !== 'validation')
    .filter((r: any) => !q || r.package_name.toLowerCase().includes(q.toLowerCase()) || r.version.includes(q));

  return (
    <div className="fade-in">
      <PageHead kicker="Section 4 · Releases" title="All releases" lede="Every non-validation review stored by this Assay instance. Click a row to open its full evidence report." />
      <div className="card card-flush" style={{ marginBottom: 16 }}>
        <div className="card-pad">
          <div className="field" style={{ margin: 0, minWidth: 260, display: 'inline-block' }}>
            <label>Search package or version</label>
            <input className="input" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          <span className="faint tiny" style={{ marginLeft: 10, verticalAlign: 'middle' }}>{reviews.length} releases</span>
        </div>
      </div>
      {reviews.length === 0 ? (
        <EmptyState title="No releases" text="Run a review from New review → Add package or fixture." />
      ) : (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>Package</th>
                <th style={{ width: 100 }}>Version</th>
                <th style={{ width: 90 }}>Ecosystem</th>
                <th style={{ width: 90 }}>Source</th>
                <th style={{ width: 90 }}>Verdict</th>
                <th style={{ width: 70 }}>Score</th>
                <th style={{ width: 90 }}>Canary hits</th>
                <th style={{ width: 110 }}>Status</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {reviews.map((r: any) => (
                <tr key={r.id} className="clickable" onClick={() => { window.location.pathname = `/reviews/${r.id}`; }}>
                  <td>
                    <div className="cell-main">{r.package_name}</div>
                    <div className="cell-sub">{r.fixture_id || r.source}</div>
                  </td>
                  <td><div className="cell-mono">{r.version}</div></td>
                  <td><span className="tiny muted mono">{r.ecosystem}</span></td>
                  <td><span className="tiny muted mono">{r.source}</span></td>
                  <td><Stamp verdict={r.verdict} size="sm" /></td>
                  <td>{r.risk_score ?? '—'}</td>
                  <td>{r.canary_hits}</td>
                  <td>{r.status}</td>
                  <td><span className="tiny muted mono">{timeAgo(r.created_at)}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
