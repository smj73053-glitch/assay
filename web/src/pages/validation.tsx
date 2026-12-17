import { useCallback, useEffect, useState } from 'react';
import { useAuth } from '../lib/auth';
import { PageHead } from '../components/ui';
import { Stamp, EmptyState } from '../components/ui';
import { timeAgo, fmtDuration } from '../lib/format';

export function ValidationPage() {
  const { token } = useAuth();
  const [result, setResult] = useState<any>(null);
  const [err, setErr] = useState<string | null>(null);
  const [ok, setOk] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  const load = useCallback(() => {
    if (!token) return;
    fetch('/api/validation/latest', { headers: { Authorization: `Bearer ${token}` }, credentials: 'same-origin', cache: 'no-store' })
      .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
      .then((d) => { setResult(d.latest?.result || null); setRunning(Boolean(d.running)); })
      .catch((e) => setErr(e === 401 ? 'Session expired. Please sign in again.' : 'Could not load validation status.'))
  }, [token]);

  useEffect(() => { load(); }, [token, load]);

  const res = result;
  const cases = res?.cases || [];

  return (
    <div className="fade-in">
      <PageHead kicker="Section 7 · Validation" title="Calibration corpus" lede="Run the 14-package calibration corpus end-to-end and verify every fixture lands on its expected verdict. Admin only." />
      <div className="grid grid-4" style={{ marginBottom: 16 }}>
        <StatV label="Total" value={res?.total ?? 0} />
        <StatV label="Passed" value={res?.passed ?? 0} tone="ok" />
        <StatV label="Failed" value={res?.failed ?? 0} tone="bad" />
        <StatV label="False negatives" value={res?.falseNegatives ?? 0} tone="bad" />
        <StatV label="Malicious detected" value={`${res?.maliciousDetected ?? 0} / ${res?.maliciousTotal ?? 0}`} />
        <StatV label="Benign allowed" value={`${res?.benignAllowed ?? 0} / ${res?.benignTotal ?? 0}`} />
        <StatV label="Avg duration" value={fmtDuration(res?.avgDurationMs)} />
        <StatV label="Last run" value={res?.startedAt ? timeAgo(res.startedAt) : '—'} />
      </div>
      <div className="card card-flush" style={{ marginBottom: 16 }}>
        <div className="card-pad">
          {!running ? (
            <>
              <button className="btn" disabled={!token || running} onClick={run} style={{ marginRight: 10 }}>
                Run validation corpus
              </button>
              {ok && <div className="form-ok">{ok}</div>}
            </>
          ) : (
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 10 }}>
              <span className="spinner" /> <strong>Validation run in progress…</strong>
            </div>
          )}
          {err && <div className="form-error">{err}</div>}
          {res && !running && (
            <p className="tiny muted" style={{ marginTop: 8 }}>
              {res.passed}/{res.total} passed · {res.maliciousDetected}/{res.maliciousTotal} malicious detected · {res.benignAllowed}/{res.benignTotal} benign allowed · {res.falsePositives} false positives · {res.falseNegatives} false negatives.
            </p>
          )}
        </div>
      </div>
      {res && cases.length ? (
        <div className="card card-flush table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>Fixture</th>
                <th style={{ width: 110 }}>Package</th>
                <th style={{ width: 90 }}>Expected</th>
                <th style={{ width: 90 }}>Actual</th>
                <th style={{ width: 80 }}>Result</th>
                <th style={{ width: 110 }}>Score</th>
                <th style={{ width: 100 }}>Canary hits</th>
                <th>Triggered rules</th>
              </tr>
            </thead>
            <tbody>
              {cases.map((c: any) => (
                <tr key={c.fixtureId}>
                  <td><div className="cell-main">{c.fixtureId}</div><div className="cell-sub">{c.ecosystem}</div></td>
                  <td><div className="cell-mono">{c.package} @ {c.version}</div></td>
                  <td><Stamp verdict={c.expected} size="sm" /></td>
                  <td><Stamp verdict={c.actual} size="sm" /></td>
                  <td>{c.passed ? <span className="tag tag-ok">pass</span> : <span className="tag tag-bad">fail</span>}</td>
                  <td>{c.riskScore ?? '—'}</td>
                  <td>{c.canaryHits}</td>
                  <td><span className="tiny muted mono">{c.triggeredRules.join(', ') || '—'}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (!running && !result && (
        <EmptyState title="No validation run yet" text="Run the calibration corpus to verify detection across all 14 fixtures." />
      ))}
    </div>
  );

  function run() {
    setErr(null); setOk(null); setRunning(true);
    fetch('/api/validation/run', { method: 'POST', headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` }, credentials: 'same-origin', body: '{}' })
      .then(async (r) => {
        if (!r.ok) {
          const j = await r.json().catch(() => ({}));
          throw new Error(j.message || `Validation run failed (HTTP ${r.status}).`);
        }
        return r.json();
      })
      .then((d) => { setResult(d.result); setOk('Validation run completed.'); })
      .catch((e) => setErr(e.message))
      .finally(() => { setRunning(false); setTimeout(() => setOk(null), 4000); });
  }
}

function StatV({ label, value, tone }: { label: string; value: string | number; tone?: 'ok' | 'bad' }) {
  return (
    <div className="stat" style={{ borderColor: 'var(--rule)' }}>
      <div className="stat-label">{label}</div>
      <div className="stat-value" style={{ color: tone === 'ok' ? 'var(--ok)' : tone === 'bad' ? 'var(--bad)' : 'var(--accent)' }}>{value}</div>
    </div>
  );
}
