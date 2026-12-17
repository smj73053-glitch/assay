#!/usr/bin/env node
/**
 * Assay CLI — command-line interface for the Assay release review laboratory.
 *
 * Commands:
 *   assay review <pkg@ver> [--wait] [--compare <ver>] [--json]
 *   assay review --fixture <id> [--wait] [--json]
 *   assay verify <attestation-id|file>
 *   assay gate <attestation-id|file>  (exit 0 on allow, nonzero otherwise)
 *   assay --help
 *
 * Requires ASSAY_URL (default http://127.0.0.1:4310) and optionally
 * ASSAY_TOKEN (a bearer token created via the UI /api/tokens).
 */
import { readFileSync } from 'node:fs';

const ASSAY_URL = process.env.ASSAY_URL || 'http://127.0.0.1:4310';
const TOKEN = process.env.ASSAY_TOKEN || '';

const argv = process.argv.slice(2);
const cmd = argv[0];

function usage() {
  console.log(`Assay v1.0.0 — release review laboratory CLI

Usage:
  assay review <pkg@ver> [--wait] [--compare <ver>] [--json]
  assay review --fixture <id> [--wait] [--json]
  assay verify <attestation-id|file>
  assay gate <attestation-id|file>
  assay --help

Environment:
  ASSAY_URL   Base URL of the Assay server (default: http://127.0.0.1:4310)
  ASSAY_TOKEN Bearer API token created via the UI (required for mutations)

Exit codes:
  review: 0 on submitted, 1 on error
  verify: 0 if signature valid, 1 otherwise
  gate:   0 if effective verdict is allow, 1 otherwise
`);
}

async function fetchApi(path: string, opts: { method?: string; body?: any } = {}): Promise<any> {
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (TOKEN) headers['authorization'] = `Bearer ${TOKEN}`;
  const res = await fetch(`${ASSAY_URL}${path}`, {
    method: opts.method ?? 'GET',
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  let data: any = null;
  const text = await res.text();
  if (text) try { data = JSON.parse(text); } catch { data = text; }
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${data?.message || data?.error || data || text}`);
  return data;
}

function parsePkgArg(arg: string): { name: string; version: string } | null {
  const m = arg.match(/^(.+)@(.+)$/);
  if (!m) return null;
  return { name: m[1], version: m[2] };
}

async function main(): Promise<number> {
  if (!cmd || cmd === '--help' || cmd === '-h') {
    usage();
    return 0;
  }

  if (cmd === 'review') {
    const rest = argv.slice(1);
    let wait = false;
    let jsonOut = false;
    let compare: string | null = null;
    let fixtureId: string | null = null;
    let pkgArg: string | null = null;
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i];
      if (a === '--wait') wait = true;
      else if (a === '--json') jsonOut = true;
      else if (a === '--compare' && rest[i + 1]) { compare = rest[++i]; }
      else if (a === '--fixture' && rest[i + 1]) { fixtureId = rest[++i]; }
      else if (!a.startsWith('--')) pkgArg = a;
    }

    let body: any = {};
    if (fixtureId) {
      body = { source: 'fixture', fixtureId };
    } else if (pkgArg) {
      const parsed = parsePkgArg(pkgArg);
      if (!parsed) {
        console.error('Invalid package argument. Use <name>@<version>, e.g. litellm@1.82.8');
        return 1;
      }
      body = { source: 'registry', packageName: parsed.name, version: parsed.version };
      if (compare) body.compareVersion = compare;
    } else {
      console.error('Specify a package (pkg@ver) or --fixture <id>.');
      return 1;
    }

    try {
      const created = await fetchApi('/api/reviews', { method: 'POST', body });
      const id = created.review.id;
      if (jsonOut) console.log(JSON.stringify({ review: id, status: 'submitted' }, null, 2));
      else console.log(`Review ${id} submitted (${created.review.package_name}@${created.review.version}).`);
      if (!wait) return 0;

      // Poll until complete.
      for (let i = 0; i < 240; i++) {
        await new Promise((r) => setTimeout(r, 1000));
        const detail = await fetchApi(`/api/reviews/${encodeURIComponent(id)}`);
        const st = detail.review.status;
        if (st === 'completed' || st === 'failed') {
          const verdict = detail.effectiveVerdict ?? detail.review.verdict;
          if (jsonOut) console.log(JSON.stringify({ review: id, status: st, verdict, riskScore: detail.review.risk_score, canaryHits: detail.review.canary_hits, decision: detail.review.decision }, null, 2));
          else console.log(`Review ${id}: ${st} → verdict ${verdict} (risk ${detail.review.risk_score}, canary hits ${detail.review.canary_hits}).`);
          return verdict === 'block' ? 1 : 0;
        }
      }
      console.error(`Review ${id} did not complete in time.`);
      return 1;
    } catch (err) {
      console.error(`Review failed: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
  }

  if (cmd === 'verify') {
    const target = argv[1];
    if (!target) { console.error('Specify an attestation id or file path.'); return 1; }
    try {
      let payload: any, signature: string;
      if (target.endsWith('.json') || target.includes('"')) {
        const doc = JSON.parse(readFileSync(target, 'utf8'));
        payload = doc.payload ?? doc;
        signature = doc.signature;
      } else {
        const doc = await fetchApi(`/api/attestations/${encodeURIComponent(target)}`);
        payload = doc.payload;
        signature = doc.signature;
      }
      const valid = await fetchApi('/api/verify', { method: 'POST', body: { payload, signature } });
      if (jsonOut || true) {
        console.log(JSON.stringify({ valid: valid.valid, keyId: valid.keyId }, null, 2));
      }
      return valid.valid ? 0 : 1;
    } catch (err) {
      console.error(`Verify failed: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
  }

  if (cmd === 'gate') {
    const target = argv[1];
    if (!target) { console.error('Specify an attestation id or file path.'); return 1; }
    try {
      let verdict: string | null = null;
      if (target.endsWith('.json')) {
        const doc = JSON.parse(readFileSync(target, 'utf8'));
        verdict = doc.payload?.verdict ?? doc.payload?.decision;
      } else {
        const doc = await fetchApi(`/api/reviews/${encodeURIComponent(target)}`);
        verdict = doc.effectiveVerdict ?? doc.review.verdict;
      }
      console.log(`Gate verdict: ${verdict}`);
      return verdict === 'allow' ? 0 : 1;
    } catch (err) {
      console.error(`Gate failed: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
  }

  console.error(`Unknown command: ${cmd}`);
  usage();
  return 1;
}

main().then((code) => process.exit(code)).catch((err) => {
  console.error(`Fatal: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
