import { useState } from 'react';
import { useAuth } from '../lib/auth';
import { ErrorBox, PageHead } from '../components/ui';

export function NewReviewPage() {
  const { token } = useAuth();
  const [source, setSource] = useState<'registry' | 'fixture'>('registry');
  const [pkg, setPkg] = useState('');
  const [ver, setVer] = useState('');
  const [compareVer, setCompareVer] = useState('');
  const [fixtureId, setFixtureId] = useState('');
  const [err, setErr] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [created, setCreated] = useState<string | null>(null);

  async function create(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    const body: any = { source };
    if (source === 'registry') {
      body.packageName = pkg.trim();
      body.version = ver.trim();
      if (compareVer.trim()) body.compareVersion = compareVer.trim();
    } else {
      body.fixtureId = fixtureId.trim();
    }
    setSubmitting(true);
    try {
      const res = await fetch('/api/reviews', {
        method: 'POST',
        headers: { 'content-type': 'application/json', Authorization: `Bearer ${token}` },
        credentials: 'same-origin',
        body: JSON.stringify(body),
      });
      if (!res.ok) {
        const j = await res.json().catch(() => ({}));
        setErr(j.message || `Review creation failed (HTTP ${res.status}).`);
        setSubmitting(false);
        return;
      }
      const j = await res.json();
      setCreated(j.review.id);
      window.location.pathname = `/reviews/${j.review.id}`;
    } catch {
      setErr('Cannot reach the Assay server.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="fade-in">
      <PageHead kicker="Section 3 · New review" title="Start a review" lede="Detonate a release in the sealed sandbox. Choose a registry package (npm) or a local calibration fixture." />
      {err && <ErrorBox message={err} />}
      <div className="card card-flush" style={{ maxWidth: 560 }}>
        <div className="card-pad">
          <div className="seg" style={{ marginBottom: 14 }}>
            <button className={`btn btn-sm ${source === 'registry' ? 'btn' : 'btn-ghost'}`} onClick={() => setSource('registry')} style={{ flex: 1 }}>Registry package</button>
            <button className={`btn btn-sm ${source === 'fixture' ? 'btn' : 'btn-ghost'}`} onClick={() => setSource('fixture')} style={{ flex: 1 }}>Calibration fixture</button>
          </div>
          <form onSubmit={create}>
            {source === 'registry' && (
              <>
                <div className="field">
                  <label>Package name</label>
                  <input className="input" value={pkg} onChange={(e) => setPkg(e.target.value)} placeholder="e.g. litellm or @scope/pkg" required />
                </div>
                <div className="field">
                  <label>Version (semver)</label>
                  <input className="input" value={ver} onChange={(e) => setVer(e.target.value)} placeholder="e.g. 1.82.8" required />
                </div>
                <div className="field">
                  <label>Compare version (optional)</label>
                  <input className="input" value={compareVer} onChange={(e) => setCompareVer(e.target.value)} placeholder="e.g. 1.82.7" />
                  <p className="hint">When set, Assay produces a differential capability diff against the earlier reviewed release.</p>
                </div>
              </>
            )}
            {source === 'fixture' && (
              <div className="field">
                <label>Fixture</label>
                <input className="input" value={fixtureId} onChange={(e) => setFixtureId(e.target.value)} placeholder="e.g. cred-stealer-npmrc" required />
                <p className="hint">Run the local calibration corpus to exercise static analysis, sandbox detonation, and policy.</p>
              </div>
            )}
            <button className="btn btn-block" disabled={submitting}>
              {submitting ? 'Creating review…' : 'Start review'}
            </button>
          </form>
        </div>
      </div>
      {created && (
        <div className="form-ok" role="status">
          Review created. <a href={`/reviews/${created}`}>Open report</a>
        </div>
      )}
    </div>
  );
}
