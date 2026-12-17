import { useEffect, useState } from 'react';
import { useAuth } from '../lib/auth';
import { Stamp, ErrorBox, PageHead, EmptyState, Skeleton } from '../components/ui';
import { timeAgo } from '../lib/format';

export function TriagePage() {
  const { token } = useAuth();
  const [data, setData] = useState<any>(null);
  const [err, setErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState<{ verdict: string; package: string }>({ verdict: '', package: '' });

  useEffect(() => {
    if (!token) return;
    setLoading(true);
    const url = new URL('/api/reviews', window.location.origin);
    if (filter.verdict) url.searchParams.set('verdict', filter.verdict);
    if (filter.package) url.searchParams.set('package', filter.package);
    fetch(url.toString(), { headers: { Authorization: `Bearer ${token}` }, credentials: 'same-origin', cache: 'no-store' })
      .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
      .then(setData)
      .catch((e) => setErr(e === 401 ? 'Session expired. Please sign in again.' : 'Could not load reviews.'))
      .finally(() => setLoading(false));
  }, [token, filter.verdict, filter.package]);

  if (loading) return <Skeleton h={140} style={{ width: '90%' }} />;
  if (err) return <ErrorBox message={err} />;
  const reviews = (data?.reviews || []).slice(0, 200);

  return (
    <div className="fade-in">
      <PageHead kicker="Section 2 · Triage queue" title="Review queue" lede="All reviews, newest first. Filter by verdict or package name. Click a row to open its full evidence report." />
      <div className="card card-flush" style={{ marginBottom: 18 }}>
        <div className="card-pad" style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
          <div className="field" style={{ margin: 0, minWidth: 160 }}>
            <label>Verdict filter</label>
            <select className="input" value={filter.verdict} onChange={(e) => setFilter({ ...filter, verdict: e.target.value })}>
              <option value="">Any verdict</option>
              <option value="allow">Allow</option>
              <option value="review">Review</option>
              <option value="block">Block</option>
            </select>
          </div>
          <div className="field" style={{ margin: 0, minWidth: 220 }}>
            <label>Package contains</label>
            <input className="input" value={filter.package} onChange={(e) => setFilter({ ...filter, package: e.target.value })} />
          </div>
          <div className="faint tiny" style={{ marginLeft: 10 }}>{reviews.length} reviews</div>
        </div>
      </div>
      {reviews.length === 0 ? (
        <EmptyState title="No reviews match" text="Try clearing the filters, or run a new review." />
      ) : (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>Package</th>
                <th style={{ width: 100 }}>Version</th>
                <th style={{ width: 100 }}>Ecosystem</th>
                <th style={{ width: 90 }}>Verdict</th>
                <th style={{ width: 70 }}>Score</th>
                <th style={{ width: 90 }}>Canary hits</th>
                <th style={{ width: 130 }}>Status</th>
                <th style={{ width: 150 }}>Created</th>
                <th style={{ width: 110 }} />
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
                  <td><Stamp verdict={r.verdict} size="sm" /></td>
                  <td>{r.risk_score ?? '—'}</td>
                  <td>{r.canary_hits}</td>
                  <td>{r.status}</td>
                  <td><span className="tiny muted mono">{timeAgo(r.created_at)}</span></td>
                  <td style={{ textAlign: 'right' }}>
                    <a href={`/reviews/${r.id}`} className="btn btn-ghost btn-sm">Open</a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
