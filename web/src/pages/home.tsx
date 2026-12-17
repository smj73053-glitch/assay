import { useEffect, useState } from 'react';
import { useAuth } from '../lib/auth';
import { Stamp, ErrorBox, SectionHead, PageHead, Skeleton, EmptyState } from '../components/ui';
import { TrendChart, CapabilityBars } from '../components/charts';
import { timeAgo, verdictTone } from '../lib/format';

export function Home() {
  const { token } = useAuth();
  const [data, setData] = useState<any>(null);
  const [err, setErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!token) return;
    setLoading(true);
    fetch('/api/overview', { headers: { Authorization: `Bearer ${token}` }, credentials: 'same-origin', cache: 'no-store' })
      .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
      .then(setData)
      .catch((e) => setErr(e === 401 ? 'Session expired. Please sign in again.' : 'Could not load overview.'))
      .finally(() => setLoading(false));
  }, [token]);

  if (loading) return <div className="fade-in"><Skeleton h={120} style={{ width: '70%' }} /><Skeleton h={40} style={{ width: '45%' }} /></div>;
  if (err) return <ErrorBox message={err} />;
  const s = data.stats || {};
  const trend = data.trend || [];
  const caps = data.capabilityDistribution || [];
  const recent = data.recent || [];

  return (
    <div className="fade-in">
      <PageHead kicker="Section 1 · Overview" title={<span><em>Assay</em> review laboratory</span>} lede="Live summary of reviews run through this Assay instance: verdicts, trend, capability distribution, and the latest completed reviews." />
      <div className="grid grid-4" style={{ marginBottom: 22 }}>
        <Stat label="Total reviews" value={s.total ?? 0} accent="accent" />
        <Stat label="Completed" value={s.completed ?? 0} accent="accent" />
        <Stat label="Allowed" value={s.allow ?? 0} accent="ok" sub={s.allow ? `${Math.round(((s.allow / Math.max(1, s.completed)) * 100))}%` : '0%'} />
        <Stat label="Review" value={s.review ?? 0} accent="review" sub={s.review ? `${Math.round(((s.review / Math.max(1, s.completed)) * 100))}%` : '0%'} />
        <Stat label="Blocked" value={s.block ?? 0} accent="bad" sub={s.block ? `${Math.round(((s.block / Math.max(1, s.completed)) * 100))}%` : '0%'} />
        <Stat label="Canary hits" value={s.canaryHits ?? 0} accent="bad" />
        <Stat label="Hooks observed" value={s.hooks ?? 0} accent="info" />
        <Stat label="Sandboxed" value={s.sandboxed ?? 0} accent="ok" />
      </div>
      <div className="grid grid-review" style={{ gap: 16 }}>
        <div className="card card-flush" style={{ gridColumn: 'span 2' }}>
          <SectionHead num="1.2" title="Review trend" note="Last 14 days by verdict (allow / review / block)." />
          <TrendChart data={trend} />
        </div>
        <div className="card card-flush">
          <SectionHead num="1.3" title="Capability distribution" note="Capabilities observed across completed reviews, ranked by frequency." />
          {caps.length ? <CapabilityBars items={caps} /> : <EmptyCap /> }
        </div>
      </div>
      <SectionHead num="1.4" title="Latest reviews" note="Most recent completed reviews first. Click a row to open its full report." action={<a href="/releases" className="btn btn-ghost btn-sm">All releases</a>} />
      <div className="card card-flush table-wrap">
        {recent.length ? (
          <table className="data">
            <thead>
              <tr>
                <th style={{ width: 120 }}>Package</th>
                <th style={{ width: 90 }}>Version</th>
                <th style={{ width: 90 }}>Verdict</th>
                <th style={{ width: 90 }}>Score</th>
                <th style={{ width: 120 }}>Canary hits</th>
                <th style={{ width: 90 }}>Stage</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {recent.map((r: any) => (
                <tr key={r.id} className="clickable" onClick={() => { window.location.pathname = `/reviews/${r.id}`; }}>
                  <td>
                    <div className="cell-main">{r.package_name}</div>
                    <div className="cell-sub">{r.source}</div>
                  </td>
                  <td><div className="cell-mono">{r.version}</div></td>
                  <td><Stamp verdict={r.verdict} size="sm" /></td>
                  <td>{r.risk_score ?? '—'}</td>
                  <td>{r.canary_hits}</td>
                  <td>{r.status}</td>
                  <td><span className="tiny muted mono">{timeAgo(r.created_at)}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <EmptyState title="No reviews yet" text="Run your first review from New review → Add package or fixture." />
        )}
      </div>
    </div>
  );
}

function Stat({ label, value, accent, sub }: { label: string; value: number; accent: 'accent' | 'ok' | 'review' | 'bad' | 'info'; sub?: string }) {
  const tone = verdictTone(accent as any);
  return (
    <div className="stat" style={{ borderColor: 'var(--rule)' }}>
      <div className="stat-label">{label} <span className="faint">{sub}</span></div>
      <div className="stat-value" style={{ color: tone === 'bad' ? 'var(--bad)' : tone === 'ok' ? 'var(--ok)' : 'var(--accent)' }}>{value}</div>
      <div className="stat-foot" style={{ color: 'var(--muted)' }}></div>
    </div>
  );
}

function EmptyCap() {
  return (
    <div className="empty" style={{ paddingTop: 130 }}>
      <div className="empty-icon" style={{ borderColor: 'var(--rule-strong)' }}>—</div>
      <div className="empty-title">No capabilities yet</div>
      <p className="empty-text">Run reviews to populate the capability distribution chart.</p>
    </div>
  );
}
