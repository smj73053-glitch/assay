import { useEffect, useState } from 'react';
import { useAuth } from '../lib/auth';
import { ErrorBox, PageHead } from '../components/ui';
import { Stamp, EmptyState, Skeleton, CopyButton } from '../components/ui';
import { timeAgo, prettyJson } from '../lib/format';

export function AttestationsPage() {
  const { token } = useAuth();
  const [data, setData] = useState<any>(null);
  const [err, setErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!token) return;
    setLoading(true);
    fetch('/api/attestations?limit=200', { headers: { Authorization: `Bearer ${token}` }, credentials: 'same-origin', cache: 'no-store' })
      .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
      .then(setData)
      .catch((e) => setErr(e === 401 ? 'Session expired. Please sign in again.' : 'Could not load attestations.'))
      .finally(() => setLoading(false));
  }, [token]);

  if (loading) return <Skeleton h={200} style={{ width: '100%' }} />;
  if (err) return <ErrorBox message={err} />;
  const atts = data?.attestations || [];
  return (
    <div className="fade-in">
      <PageHead kicker="Section 6 · Attestations" title="Signed statements" lede="Ed25519-signed review and decision attestations. Each can be verified publicly with /api/verify or the embedded public key." />
      <div className="card card-flush" style={{ marginBottom: 14 }}>
        <div className="card-pad">
          {atts.length ? <span className="faint tiny">{atts.length} attestation(s) · algorithm: ed25519 · canonicalization: sorted-key JSON</span> : <span className="faint tiny">No attestations yet.</span>}
        </div>
      </div>
      {atts.length === 0 ? (
        <EmptyState title="No attestations" text="Attestations are created when a review completes or a human decision is recorded." />
      ) : (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th style={{ width: 100 }}>ID</th>
                <th style={{ width: 110 }}>Kind</th>
                <th style={{ width: 120 }}>Review</th>
                <th style={{ width: 90 }}>Status</th>
                <th>Issuer / created</th>
                <th style={{ width: 140 }} />
              </tr>
            </thead>
            <tbody>
              {atts.map((a: any) => (
                <tr key={a.id}>
                  <td><div className="cell-main cell-mono">{a.id}</div></td>
                  <td><span className="tiny muted mono">{a.kind.replace('https://assay.local/attestation/', '').replace('/v1', '')}</span></td>
                  <td><a href={`/reviews/${a.reviewId}`} className="cell-main">{a.reviewId}</a></td>
                  <td><Stamp verdict={a.payload?.decision || a.payload?.verdict || 'review'} size="sm" /></td>
                  <td><div className="cell-sub">{a.issuer}</div><div className="tiny muted mono">{timeAgo(a.createdAt)}</div></td>
                  <td style={{ textAlign: 'right' }}>
                    <a href={`/api/attestations/${a.id}`} className="btn btn-ghost btn-sm" target="_blank" rel="noopener noreferrer">Document</a>
                    <CopyButton text={prettyJson(a.payload)} label="Copy payload" />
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
