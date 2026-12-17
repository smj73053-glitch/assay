import { useEffect, useRef, useState } from 'react';
import { useAuth } from '../lib/auth';
import { Stamp, ErrorBox, SectionHead, PageHead, EmptyState, Severity, Loading } from '../components/ui';
import { timeAgo, fmtDuration, verdictLabel, humanStage, relTime, prettyJson, verdictTone, fmtBytes } from '../lib/format';

export function ReleasePage({ id }: { id: string }) {
  const { token } = useAuth();
  const [detail, setDetail] = useState<any>(null);
  const [err, setErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [decisionErr, setDecisionErr] = useState<string | null>(null);
  const [decisionOk, setDecisionOk] = useState<string | null>(null);
  const esRef = useRef<EventSource | null>(null);
  const pollRef = useRef<number | null>(null);

  useEffect(() => {
    if (!token) return;
    setLoading(true);
    const load = () => {
      fetch(`/api/reviews/${encodeURIComponent(id)}`, { headers: { Authorization: `Bearer ${token}` }, credentials: 'same-origin', cache: 'no-store' })
        .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
        .then(setDetail)
        .catch((e) => setErr(e === 401 ? 'Session expired. Please sign in again.' : 'Could not load review.'))
        .finally(() => setLoading(false));
    };
    load();
    pollRef.current = window.setInterval(load, 4000);

    // SSE for live progress while review is running.
    const es = new EventSource(`/api/reviews/${encodeURIComponent(id)}/stream`);
    esRef.current = es;
    es.onmessage = () => { load(); };
    es.onerror = () => { /* SSE may close; polling keeps us in sync */ };
    return () => {
      if (pollRef.current) window.clearInterval(pollRef.current);
      es.close();
    };
  }, [token, id]);

  if (loading) return <Loading label="Loading review…" />;
  if (err) return <ErrorBox message={err} />;
  if (!detail) return null;

  const r = detail.review;
  const finished = r.status === 'completed' || r.status === 'failed';
  const decision = detail.effectiveVerdict;

  return (
    <div className="fade-in">
      <PageHead kicker={`Section 4 · Review ${r.id}`} title={`${r.package_name} @ ${r.version}`} lede={`Ecosystem: ${r.ecosystem} &nbsp;·&nbsp; Source: ${r.source} &nbsp;·&nbsp; Status: ${humanStage(r.status)}`} />
      <div className="grid grid-4" style={{ marginBottom: 18 }}>
        <StatV label="Verdict" value={verdictLabel(decision)} tone={verdictTone(decision)} stamp />
        <StatV label="Risk score" value={detail.risk?.score ?? '—'} />
        <StatV label="Canary hits" value={r.canary_hits} />
        <StatV label="Duration" value={fmtDuration(r.duration_ms)} />
      </div>
      {finished && (
        <div className="card card-flush" style={{ marginBottom: 16 }}>
          <div className="card-pad">
            <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap', marginBottom: 8 }}>
              <Stamp verdict={decision} size="lg" sub={r.status === 'failed' ? 'failed' : 'machine verdict'} />
              {r.decision && (
                <div style={{ borderLeft: '2px solid var(--rule)', paddingLeft: 10, display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span className="faint tiny">Human decision:</span>
                  <Stamp verdict={r.decision.action} size="md" />
                  <span className="tiny muted mono">{timeAgo(r.decision.created_at)}</span>
                </div>
              )}
            </div>
            {detail.policy && (
              <div className="finding" style={{ marginTop: 10, padding: '10px 0' }}>
                <span className="faint tiny" style={{ marginRight: 6 }}>Policy:</span>
                {detail.policy.matchedRules.map((rule: string, i: number) => (
                  <span key={i} className="tag tag-accent" style={{ marginRight: 6 }}>{rule}</span>
                ))}
                <span className="faint muted tiny" style={{ marginLeft: 8 }}>{detail.policy.reasons.join(' | ')}</span>
              </div>
            )}
          </div>
        </div>
      )}

      <div className="grid grid-sidebar" style={{ gap: 16 }}>
        <div>
          <TabsDetail detail={detail} token={token!} />
        </div>
        <div>
          <Sidebar detail={detail} onDecision={decide} decisionErr={decisionErr} decisionOk={decisionOk} />
        </div>
      </div>
    </div>
  );

  function decide(action: 'allow' | 'block', reason: string) {
    setDecisionErr(null); setDecisionOk(null);
    fetch(`/api/reviews/${encodeURIComponent(id)}/decision`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
      credentials: 'same-origin',
      body: JSON.stringify({ action, reason }),
    })
      .then((res) => (res.ok ? res.json() : res.json().then((j: any) => { throw new Error(j.message || `Decision failed (HTTP ${res.status})`); })))
      .then(() => {
        setDecisionOk(`${action} recorded.`);
        setDetail((d: any) => ({ ...d, review: { ...d.review, decision: { action, actor: 'you', reason, created_at: new Date().toISOString() } }, effectiveVerdict: action }));
      })
      .catch((e) => setDecisionErr(e.message))
      .finally(() => { setTimeout(() => { setDecisionErr(null); setDecisionOk(null); }, 4000); });
  }
}

function StatV({ label, value, tone, stamp }: { label: string; value: string | number; tone?: 'ok' | 'warn' | 'bad' | 'neutral'; stamp?: boolean }) {
  const c = tone === 'bad' ? 'var(--bad)' : tone === 'ok' ? 'var(--ok)' : tone === 'warn' ? 'var(--warn)' : 'var(--muted)';
  return (
    <div className="stat" style={{ borderColor: 'var(--rule)' }}>
      <div className="stat-label">{label}</div>
      {stamp ? (
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: c }}>
          <Stamp verdict={String(value).toLowerCase() as any} size="md" />
        </span>
      ) : (
        <div className="stat-value" style={{ color: c }}>{value}</div>
      )}
    </div>
  );
}

function TabsDetail({ detail, token }: { detail: any; token: string }) {
  const [tab, setTab] = useState<'report' | 'evidence' | 'timeline' | 'attest' | 'export'>('report');

  return (
    <div>
      <div className="tabs">
        <button onClick={() => setTab('report')} className={tab === 'report' ? 'active' : ''} style={{ flex: 1 }}>1 · Report</button>
        <button onClick={() => setTab('evidence')} className={tab === 'evidence' ? 'active' : ''} style={{ flex: 1 }}>2 · Evidence</button>
        <button onClick={() => setTab('timeline')} className={tab === 'timeline' ? 'active' : ''} style={{ flex: 1 }}>3 · Timeline</button>
        <button onClick={() => setTab('attest')} className={tab === 'attest' ? 'active' : ''} style={{ flex: 1 }}>4 · Attestations</button>
        <button onClick={() => setTab('export')} className={tab === 'export' ? 'active' : ''} style={{ flex: 1 }}>5 · Export</button>
      </div>
      <div style={{ marginTop: 16 }}>
        {tab === 'report' && <ReportPanel detail={detail} />}
        {tab === 'evidence' && <EvidencePanel detail={detail} />}
        {tab === 'timeline' && <TimelinePanel detail={detail} />}
        {tab === 'attest' && <AttestPanel detail={detail} />}
        {tab === 'export' && <ExportPanel detail={detail} token={token} />}
      </div>
    </div>
  );
}

function ReportPanel({ detail }: { detail: any }) {
  const s = detail.static;
  const risk = detail.risk;
  const pol = detail.policy;
  const diff = detail.diff;
  const sandbox = detail.sandbox;

  return (
    <div className="grid grid-2" style={{ gap: 16 }}>
      <div className="card card-flush" style={{ gridColumn: 'span 1' }}>
        <SectionHead num="4.1" title="Static analysis" note="Package.json hooks, implicit builds, pth files, obfuscation, credential references." />
        {s ? (
          <>
            <p className="tiny muted mono">Profile: {s.profile} &nbsp;·&nbsp; Files: {s.fileCount} &nbsp;·&nbsp; {fmtBytes(s.totalBytes)} &nbsp;·&nbsp; Fingerprint: {s.fingerprint?.slice(0, 16)}…</p>
            {s.hooks.length ? (
              <div className="finding" style={{ marginTop: 8 }}>
                <div className="finding-top"><span className="finding-title">Lifecycle hooks</span></div>
                <div className="finding-detail">{s.hooks.map((h: any) => `${h.event}: ${h.command}`).join('; ')}</div>
              </div>
            ) : <p className="tiny muted">No install-time hooks detected.</p>}
            {s.findings.length ? (
              <div style={{ marginTop: 10 }}>
                {s.findings.map((f: any) => (
                  <div className="finding" key={f.id}>
                    <div className="finding-top">
                      <span className="finding-title">{f.title}</span>
                      <Severity value={f.severity} label={false} />
                    </div>
                    <div className="finding-detail">{f.detail}</div>
                    {f.evidence && (
                      <div className="finding-evidence">{Array.isArray(f.evidence) ? f.evidence.join(' · ') : f.evidence}</div>
                    )}
                  </div>
                ))}
              </div>
            ) : <p className="tiny muted mt-small">No static findings.</p>}
            {s.skipped.length && (
              <p className="tiny muted" style={{ marginTop: 8 }}>{s.skipped.join('; ')}</p>
            )}
          </>
        ) : <p className="tiny muted">No static report.</p>}
      </div>

      <div className="card card-flush" style={{ gridColumn: 'span 1' }}>
        <SectionHead num="4.2" title="Risk &amp; policy" note="Machine verdict, score breakdown, and matched policy rules." />
        {risk ? (
          <>
            <div className="finding" style={{ marginBottom: 10 }}>
              <div className="finding-top"><span className="finding-title">Risk score</span> <span style={{ marginLeft: 8, fontFamily: 'var(--font-display)', fontSize: 20 }}>{risk.score}</span></div>
              <div className="finding-detail">{risk.summary}</div>
            </div>
            {risk.findings.length ? (
              <div style={{ marginTop: 6 }}>
                {risk.findings.map((f: any) => (
                  <div className="rule-line" key={f.id}>
                    <Severity value={f.severity} label={true} />
                    <span style={{ flex: 1 }}>{f.title}</span>
                    <span className="faint">{f.category}</span>
                  </div>
                ))}
              </div>
            ) : <p className="tiny muted">No risk findings.</p>}
          </>
        ) : <p className="tiny muted">No risk report.</p>}
        {pol ? (
          <div className="finding" style={{ marginTop: 12 }}>
            <div className="finding-top"><span className="finding-title">Policy evaluation</span></div>
            <div className="finding-detail">{pol.reasons.join(' | ')}</div>
            <div className="finding-detail" style={{ marginTop: 4 }}>
              Matched: {pol.matchedRules.join(', ') || 'none'} &nbsp;·&nbsp; {pol.verdict}
            </div>
          </div>
        ) : null}
      </div>

      {diff && diff.comparable && (
        <div className="card card-flush" style={{ gridColumn: 'span 2', marginTop: 16 }}>
          <SectionHead num="4.3" title="Differential review vs baseline" note={`Compared against ${diff.baseVersion || 'prior release'}.`} />
          <div className="finding">
            <div className="finding-detail">
              <strong>New capabilities:</strong> {diff.newCapabilities.join(', ') || 'none'} &nbsp;·&nbsp;
              <strong>New domains:</strong> {diff.newDomains.join(', ') || 'none'} &nbsp;·&nbsp;
              <strong>New secret reads:</strong> {diff.newSecretReads.join(', ') || 'none'} &nbsp;·&nbsp;
              <strong>Risk delta:</strong> {diff.riskDelta > 0 ? '+' : ''}{diff.riskDelta}
            </div>
            <div className="finding-detail" style={{ marginTop: 6 }}>{diff.summary.join(' ')}</div>
          </div>
        </div>
      )}

      {sandbox && (
        <div className="card card-flush" style={{ gridColumn: 'span 2', marginTop: 16 }}>
          <SectionHead num="4.4" title="Sandbox proof" note="Independent-layer integrity evidence from the sealed detonation." />
          <div className="finding">
            <div className="rule-line"><span style={{ flex: 1 }}>Engine</span> <span>{sandbox.engine || '—'}</span></div>
            <div className="rule-line"><span style={{ flex: 1 }}>Ran</span> <span>{String(sandbox.ran)}</span></div>
            <div className="rule-line"><span style={{ flex: 1 }}>Hook command</span> <span className="tiny muted mono">{sandbox.hookCommand || '—'}</span></div>
            <div className="rule-line"><span style={{ flex: 1 }}>Exit code</span> <span>{sandbox.exitCode === null ? '—' : sandbox.exitCode}</span></div>
            <div className="rule-line"><span style={{ flex: 1 }}>Timed out</span> <span>{String(!!sandbox.timedOut)}</span></div>
            <div className="rule-line"><span style={{ flex: 1 }}>Observer ready</span> <span>{String(sandbox.integrity?.observerReady)}</span></div>
            <div className="rule-line"><span style={{ flex: 1 }}>Node shim loaded</span> <span>{String(sandbox.integrity?.nodeShimLoaded)}</span></div>
            <div className="rule-line"><span style={{ flex: 1 }}>Event log present</span> <span>{String(sandbox.integrity?.eventLogPresent)}</span></div>
            {sandbox.isolation && sandbox.isolation.length && (
              <div style={{ marginTop: 6 }}>
                <div className="finding-detail" style={{ marginBottom: 4 }}>Isolation:</div>
                {sandbox.isolation.map((i: string) => <span key={i} className="tag tag-neutral">{i}</span>)}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function EvidencePanel({ detail }: { detail: any }) {
  const b = detail.behavior;
  if (!b) return <p className="tiny muted">No behavior report.</p>;
  const ind = b.indicators;
  return (
    <div className="grid grid-2" style={{ gap: 16 }}>
      <div className="card card-flush">
        <SectionHead num="4.5" title="Capabilities" note="Normalized capabilities from static + runtime observation." />
        {b.capabilities.length ? (
          <div>
            {b.capabilities.map((c: any) => (
              <div className="cap-row" key={c.key}>
                <div className="cap-name">{c.label}</div>
                <div className="cap-track"><div className={`cap-fill ${c.category}`} style={{ width: `${Math.min(100, Math.max(4, c.count * 20))}%` }} /></div>
                <div className="cap-num">{c.count}</div>
              </div>
            ))}
          </div>
        ) : <p className="tiny muted">No capabilities observed.</p>}
      </div>
      <div className="card card-flush">
        <SectionHead num="4.6" title="Behavior indicators" note="Canary exfiltration, secret reads, domains, persistence, alternate runtimes." />
        <div className="finding">
          <div className="rule-line"><span style={{ flex: 1 }}>Canary exfiltration</span> <span>{String(ind.canaryExfil)}</span></div>
          <div className="rule-line"><span style={{ flex: 1 }}>Canary labels</span> <span className="tiny muted mono">{ind.canaryLabels.join(', ') || '—'}</span></div>
          <div className="rule-line"><span style={{ flex: 1 }}>Secret reads</span> <span className="tiny muted mono">{ind.secretReads.join(', ') || '—'}</span></div>
          <div className="rule-line"><span style={{ flex: 1 }}>Secret env reads</span> <span className="tiny muted mono">{ind.secretEnvReads.join(', ') || '—'}</span></div>
          <div className="rule-line"><span style={{ flex: 1 }}>Domains</span> <span className="tiny muted mono">{ind.domains.join(', ') || '—'}</span></div>
          <div className="rule-line"><span style={{ flex: 1 }}>IPs</span> <span className="tiny muted mono">{ind.ips.join(', ') || '—'}</span></div>
          <div className="rule-line"><span style={{ flex: 1 }}>Metadata access</span> <span>{String(ind.metadataAccess)}</span></div>
          <div className="rule-line"><span style={{ flex: 1 }}>Persistence writes</span> <span className="tiny muted mono">{ind.persistenceWrites.join(', ') || '—'}</span></div>
          <div className="rule-line"><span style={{ flex: 1 }}>Propagation</span> <span>{String(ind.propagation)}</span></div>
          <div className="rule-line"><span style={{ flex: 1 }}>Alternate runtime</span> <span className="tiny muted mono">{ind.alternateRuntime.join(', ') || '—'}</span></div>
        </div>
        {ind.httpRequests.length && (
          <div style={{ marginTop: 10 }}>
            <div className="finding-top"><span className="finding-title">Captured HTTP / TLS requests</span></div>
            {ind.httpRequests.map((req: any, i: number) => (
              <div className="finding" key={i} style={{ padding: '8px 0' }}>
                <div className="finding-detail" style={{ fontFamily: 'var(--font-mono)', fontSize: 11 }}>
                  {req.method} {req.tls ? 'https://' : 'http://'}{req.host}{req.path}
                  {req.canaries.length && `  <span class="tag tag-bad" style="font-size:9px">canaries: ${req.canaries.join(',')}</span>`}
                </div>
                <div className="finding-evidence">{req.bodySample || '(no body captured)'}</div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function TimelinePanel({ detail }: { detail: any }) {
  const raw = detail.raw;
  const events = raw?.events || [];
  if (!events.length) return <EmptyState title="No events" text="The event log is empty or the review did not run the sandbox." />;
  return (
    <div className="card card-flush">
      <SectionHead num="4.7" title="Event timeline" note={`${events.count || events.length} recorded events across the sandbox layers.`} />
      <ul className="timeline">
        {events.slice(0, 60).map((ev: any, i: number) => {
          const hot = ev.t === 'http' || ev.t === 'tls' || ev.t === 'env.read' || ev.t === 'canary.exfil';
          return (
            <li key={i} className={hot ? 'hot' : ''}>
              <div className="timeline-type">{ev.src} · {ev.t}</div>
              {ev.host && <div className="timeline-meta">{ev.method || ''} {ev.host}{ev.path || ''}</div>}
              {ev.cmd && <div className="timeline-meta">{ev.cmd} {ev.args?.slice(0, 4).join(' ') || ''}</div>}
              {ev.key && <div className="timeline-meta">env key: {ev.key}</div>}
              {ev.canaries?.length && <div className="timeline-meta" style={{ color: 'var(--bad)' }}>canaries: {ev.canaries.join(', ')}</div>}
              {ev.ts !== undefined && <div className="timeline-time">{relTime(ev.ts, raw?.events?.[0]?.ts)}</div>}
            </li>
          );
        })}
        {events.length > 60 && <li style={{ color: 'var(--faint)' }}>{events.length - 60} more events not shown.</li>}
      </ul>
    </div>
  );
}

function AttestPanel({ detail }: { detail: any }) {
  const atts = detail.attestations || [];
  if (!atts.length) return <EmptyState title="No attestations" text="Review and decision attestations appear here after signing." />;
  return (
    <div className="card card-flush">
      <SectionHead num="4.8" title="Attestations" note="Ed25519-signed review and decision statements. Verify publicly with /api/verify." />
      {atts.map((a: any) => (
        <div className="finding" key={a.id}>
          <div className="finding-top">
            <span className="finding-title">{a.kind}</span>
            <span className={a.verified ? 'tag tag-ok' : 'tag tag-bad'} style={{ fontSize: 9 }}>{a.verified ? 'verified' : 'invalid'}</span>
          </div>
          <div className="finding-detail">{prettyJson(a.payload)}</div>
          <div style={{ display: 'flex', gap: 8, marginTop: 6 }}>
            <button className="btn btn-ghost btn-sm" onClick={() => verify(a.payload, a.signature)}>Verify</button>
            <button className="btn btn-ghost btn-sm" onClick={() => copyDoc(a)}>Copy JSON</button>
            <a href={`/api/attestations/${a.id}`} className="btn btn-ghost btn-sm" target="_blank" rel="noopener noreferrer">Open document</a>
          </div>
        </div>
      ))}
    </div>
  );

  async function verify(payload: any, sig: string) {
    try {
      const res = await fetch('/api/verify', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ payload, signature: sig }) });
      const j = await res.json();
      alert(j.valid ? 'Attestation signature is valid.' : 'Signature is INVALID.');
    } catch (e) {
      alert('Verification failed.');
    }
  }
  function copyDoc(a: any) {
    navigator.clipboard.writeText(JSON.stringify(a, null, 2));
  }
}

function ExportPanel({ detail, token }: { detail: any; token: string }) {
  return (
    <div className="card card-flush">
      <SectionHead num="4.9" title="Export bundle" note="Download a portable JSON bundle with the review, artifacts, decisions, and attestations." />
      <button className="btn" onClick={exportNow}>Download review bundle</button>
      <p className="tiny muted" style={{ marginTop: 8 }}>Includes: review row, static report, behavior, risk, policy, diff, sandbox meta, raw events (redacted), decisions, attestations, and the public key for offline verification.</p>
    </div>
  );

  async function exportNow() {
    try {
      const res = await fetch(`/api/reviews/${encodeURIComponent(detail.review.id)}/export`, { headers: { Authorization: `Bearer ${token}` }, credentials: 'same-origin' });
      if (!res.ok) throw new Error('Export failed.');
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `assay-${detail.review.id}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (e) {
      alert('Export failed.');
    }
  }
}

function Sidebar({ detail, onDecision, decisionErr, decisionOk }: { detail: any; onDecision: (action: 'allow' | 'block', reason: string) => void; decisionErr: string | null; decisionOk: string | null }) {
  const r = detail.review;
  const finished = r.status === 'completed' || r.status === 'failed';
  const alreadyDecided = Boolean(r.decision);
  return (
    <div className="card card-flush">
      <div className="card-pad">
        <SectionHead num="5" title="Human decision" note={finished ? 'Record an allow or block decision with a signed attestation.' : 'Waiting for the review to complete.'} />
        {!finished && (
          <div className="empty" style={{ padding: '20px 0' }}>
            <div className="empty-icon" style={{ borderColor: 'var(--rule-strong)' }}><svg width="20" height="20" fill="none" stroke="currentColor" strokeWidth="1.5"><circle cx="10" cy="10" r="8"/><path d="M10 2a8 8 0 1 0 0 16 8 8 0 0 0 0-16"/></svg></div>
            <div className="empty-title">Review running</div>
            <p className="empty-text">The sealed detonation and policy evaluation are in progress. Refresh to see the result.</p>
          </div>
        )}
        {finished && !alreadyDecided && (
          <form onSubmit={handle} style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div className="seg">
              <button type="button" className="btn btn-allow btn-sm" onClick={() => onDecision('allow', 'Reviewed and approved for install scripts.')} style={{ flex: 1 }}>Allow</button>
              <button type="button" className="btn btn-danger btn-sm" onClick={() => { document.getElementById('reason-focus')?.focus(); }} style={{ flex: 1 }}>Block</button>
            </div>
            <div className="field">
              <label>Reason (required)</label>
              <textarea id="reason-focus" className="textarea" required minLength={4} maxLength={400} placeholder="Why this decision?" />
            </div>
            <button className="btn btn-block" disabled={alreadyDecided}>Record decision</button>
            {decisionErr && <div className="form-error">{decisionErr}</div>}
            {decisionOk && <div className="form-ok">{decisionOk}</div>}
          </form>
        )}
        {alreadyDecided && (
          <div className="form-ok" role="status">
            Decision recorded: <strong>{r.decision?.action}</strong>. A signed decision attestation was created.
          </div>
        )}
      </div>
    </div>
  );

  function handle(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fd = new FormData(e.currentTarget);
    onDecision('block', String(fd.get('reason') || ''));
  }
}
