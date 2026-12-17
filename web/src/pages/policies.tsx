import { useCallback, useEffect, useState } from 'react';
import { useAuth } from '../lib/auth';
import { ErrorBox, PageHead, SectionHead } from '../components/ui';

export function PoliciesPage() {
  const { token } = useAuth();
  const [policy, setPolicy] = useState<any>(null);
  const [meta, setMeta] = useState<any>(null);
  const [draft, setDraft] = useState<any>(null);
  const [err, setErr] = useState<string | null>(null);
  const [ok, setOk] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const load = useCallback(() => {
    if (!token) return;
    fetch('/api/policy', { headers: { Authorization: `Bearer ${token}` }, credentials: 'same-origin', cache: 'no-store' })
      .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
      .then((d) => { setPolicy(d.policy); setMeta(d.meta); setDraft(JSON.parse(JSON.stringify(d.policy))); })
      .catch((e) => setErr(e === 401 ? 'Session expired. Please sign in again.' : 'Could not load policy.'));
  }, [token]);

  useEffect(() => { load(); }, [token, load]);

  if (!policy) return <div style={{ padding: 20 }}>{err ? <ErrorBox message={err} /> : <span className="tiny muted mono">Loading policy…</span>}</div>;

  return (
    <div className="fade-in">
      <PageHead kicker="Section 5 · Policy" title="Review policy" lede="Edit the default review policy. Changes are signed into the audit log and take effect immediately for new reviews." />
      <div className="card card-flush">
        <div className="card-pad">
          <div className="kv">
            <dt>Name</dt><dd>{policy.name}</dd>
            <dt>Version</dt><dd>{policy.version}</dd>
            <dt>Updated</dt><dd><span className="tiny muted mono">{meta?.updatedAt || '—'}</span> <span className="tiny muted">by {meta?.updatedBy || '—'}</span></dd>
          </div>
          <form onSubmit={save} style={{ marginTop: 16 }}>
            <SectionHead num="5.1" title="Hard block rules" note="When true, these force a block verdict regardless of score." />
            <div className="check">
              <input id="blockCanary" type="checkbox" checked={draft.rules.blockOnCanaryExfil} onChange={t('blockOnCanaryExfil')} />
              <label htmlFor="blockCanary"><span className="check-title">blockOnCanaryExfil</span><span className="check-desc">Block when a canary credential is observed leaving the sandbox.</span></label>
            </div>
            <div className="check">
              <input id="blockSecretNet" type="checkbox" checked={draft.rules.blockOnSecretReadWithNetwork} onChange={t('blockOnSecretReadWithNetwork')} />
              <label htmlFor="blockSecretNet"><span className="check-title">blockOnSecretReadWithNetwork</span><span className="check-desc">Block when credential reads combine with outbound network activity.</span></label>
            </div>
            <div className="check">
              <input id="blockProp" type="checkbox" checked={draft.rules.blockOnPropagation} onChange={t('blockOnPropagation')} />
              <label htmlFor="blockProp"><span className="check-title">blockOnPropagation</span><span className="check-desc">Block worm-like propagation (repository creation, publish attempts).</span></label>
            </div>
            <div className="check">
              <input id="blockMeta" type="checkbox" checked={draft.rules.blockOnMetadataAccess} onChange={t('blockOnMetadataAccess')} />
              <label htmlFor="blockMeta"><span className="check-title">blockOnMetadataAccess</span><span className="check-desc">Block cloud instance metadata service (IMDS) access attempts.</span></label>
            </div>
            <div className="check">
              <input id="blockPersist" type="checkbox" checked={draft.rules.blockOnPersistence} onChange={t('blockOnPersistence')} />
              <label htmlFor="blockPersist"><span className="check-title">blockOnPersistence</span><span className="check-desc">Block home-directory persistence writes (.bashrc, authorized_keys, autostart).</span></label>
            </div>
            <SectionHead num="5.2" title="Escalate-to-review rules" note="When true, these raise the verdict to review (human decision) unless a harder rule applies." />
            <div className="check">
              <input id="reviewDomain" type="checkbox" checked={draft.rules.reviewOnNewDomain} onChange={t('reviewOnNewDomain')} />
              <label htmlFor="reviewDomain"><span className="check-title">reviewOnNewDomain</span><span className="check-desc">Escalate releases contacting domains not in the allowlist.</span></label>
            </div>
            <div className="check">
              <input id="reviewSecret" type="checkbox" checked={draft.rules.reviewOnSecretRead} onChange={t('reviewOnSecretRead')} />
              <label htmlFor="reviewSecret"><span className="check-title">reviewOnSecretRead</span><span className="check-desc">Escalate releases that read credential files or secret env vars.</span></label>
            </div>
            <div className="check">
              <input id="reviewObf" type="checkbox" checked={draft.rules.reviewOnObfuscation} onChange={t('reviewOnObfuscation')} />
              <label htmlFor="reviewObf"><span className="check-title">reviewOnObfuscation</span><span className="check-desc">Escalate releases with base64/eval or invisible Unicode obfuscation.</span></label>
            </div>
            <div className="check">
              <input id="reviewAlt" type="checkbox" checked={draft.rules.reviewOnAlternateRuntime} onChange={t('reviewOnAlternateRuntime')} />
              <label htmlFor="reviewAlt"><span className="check-title">reviewOnAlternateRuntime</span><span className="check-desc">Escalate releases invoking alternate JS runtimes (e.g. bun).</span></label>
            </div>
            <SectionHead num="5.3" title="Score thresholds &amp; allowlist" note="Risk score bands and network domain allowlist." />
            <div className="field" style={{ marginBottom: 10 }}>
              <label>maxRiskAllow</label>
              <input className="input" type="number" value={draft.rules.maxRiskAllow} onChange={n('maxRiskAllow')} min="0" max="100" />
              <p className="hint">Score below this → allow.</p>
            </div>
            <div className="field" style={{ marginBottom: 10 }}>
              <label>maxRiskReview</label>
              <input className="input" type="number" value={draft.rules.maxRiskReview} onChange={n('maxRiskReview')} min="0" max="100" />
              <p className="hint">Score below this (but ≥ maxRiskAllow) → review.</p>
            </div>
            <div className="field">
              <label>Allowlisted domains (comma-separated)</label>
              <input className="input" value={draft.rules.allowDomains.join(', ')} onChange={(e) => setDraft({ ...draft, rules: { ...draft.rules, allowDomains: e.target.value.split(',').map((s: string) => s.trim()).filter(Boolean) }})} placeholder="registry.npmjs.org, *.vendor.example" />
              <p className="hint">Suffix-aware matching: `*.example.com` matches `a.example.com` but not `evilexample.com`.</p>
            </div>
            {err && <div className="form-error" style={{ marginTop: 10 }}>{err}</div>}
            {ok && <div className="form-ok" style={{ marginTop: 10 }}>{ok}</div>}
            <button className="btn" disabled={saving} type="submit">
              {saving ? 'Saving…' : 'Save policy'}
            </button>
          </form>
        </div>
      </div>
    </div>
  );

  function t(key: string) {
    return (e: React.ChangeEvent<HTMLInputElement>) => setDraft({ ...draft, rules: { ...draft.rules, [key]: e.target.checked } });
  }
  function n(key: string) {
    return (e: React.ChangeEvent<HTMLInputElement>) => setDraft({ ...draft, rules: { ...draft.rules, [key]: Number(e.target.value) || 0 } });
  }
  async function save(e: React.FormEvent) {
    e.preventDefault();
    setErr(null); setOk(null); setSaving(true);
    try {
      const res = await fetch('/api/policy', {
        method: 'PUT',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        credentials: 'same-origin',
        body: JSON.stringify(draft),
      });
      if (!res.ok) {
        const j = await res.json().catch(() => ({}));
        setErr(j.message || `Save failed (HTTP ${res.status}).`);
        return;
      }
      const j = await res.json();
      setPolicy(j.policy);
      setMeta(j.meta);
      setDraft(JSON.parse(JSON.stringify(j.policy)));
      setOk('Policy saved and logged to the audit trail.');
    } catch {
      setErr('Cannot reach the Assay server.');
    } finally {
      setSaving(false);
      setTimeout(() => setOk(null), 4000);
    }
  }
}
