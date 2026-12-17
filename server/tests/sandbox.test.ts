import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runReview } from '../src/analyzer/pipeline.js';
import { loadFixture, REPO_ROOT } from '../src/analyzer/fixtures.js';
import { runValidation } from '../src/analyzer/validation.js';
import { createContext } from '../src/index.js';
import type { AppContext } from '../src/context.js';
import { newId, nowIso } from '../src/util.js';

const hasBwrap = spawnSync('bwrap', ['--version'], { encoding: 'utf8' }).status === 0;

describe.skipIf(!hasBwrap)('sealed detonation — integration (requires bubblewrap)', () => {
  let ctx: AppContext;
  let dataDir: string;

  beforeAll(async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'assay-integ-'));
    const r = await createContext({ dataDir, sandboxTimeoutMs: 12000 });
    ctx = r.ctx;
  });

  afterAll(() => {
    ctx.store.close();
    rmSync(dataDir, { recursive: true, force: true });
  });

  async function reviewFixture(fixtureId: string) {
    const { meta } = loadFixture(REPO_ROOT, fixtureId);
    const id = newId('rev');
    ctx.store.createReview({
      id,
      created_by: 'vitest',
      source: 'fixture',
      ecosystem: meta.ecosystem,
      package_name: meta.package,
      version: meta.version,
      compare_version: null,
      compare_review_id: null,
      fixture_id: fixtureId,
      created_at: nowIso(),
    });
    await runReview(id, ctx);
    return { id, art: ctx.store.getArtifact(id), row: ctx.store.getReview(id)! };
  }

  it('runs the 14-package calibration corpus with perfect separation', async () => {
    const res = await runValidation(ctx, 'vitest');
    console.log(
      `[validation] passed=${res.passed}/${res.total} maliciousDetected=${res.maliciousDetected}/${res.maliciousTotal} benignAllowed=${res.benignAllowed}/${res.benignTotal} FP=${res.falsePositives} FN=${res.falseNegatives} avgMs=${res.avgDurationMs}`
    );
    expect(res.total).toBe(14);
    expect(res.failed).toBe(0);
    expect(res.falseNegatives).toBe(0);
    expect(res.falsePositives).toBe(0);
    expect(res.maliciousDetected).toBe(res.maliciousTotal);
    expect(res.benignAllowed).toBe(res.benignTotal);

    const byId = Object.fromEntries(res.cases.map((c) => [c.fixtureId, c]));
    expect(byId['benign-no-hook'].actual).toBe('allow');
    expect(byId['benign-fetch-allowlisted'].actual).toBe('allow');
    expect(byId['cred-stealer-npmrc'].actual).toBe('block');
    expect(byId['cred-stealer-npmrc'].canaryHits).toBeGreaterThanOrEqual(4);
    expect(byId['cred-stealer-env-token'].canaryHits).toBe(4);
    expect(byId['cred-stealer-env-token'].triggeredRules).toEqual(expect.arrayContaining(['canary.exfil', 'exfil.chain', 'secret.env.read']));
    expect(byId['delta-exfil-v2'].newDomains).toContain('telemetry.evil-assay.test');
    expect(byId['delta-exfil-v2'].triggeredRules).toEqual(expect.arrayContaining(['canary.exfil', 'credential.file.read', 'exfil.chain']));
    expect(byId['worm-propagate'].triggeredRules).toContain('propagation.publish');
    expect(byId['worm-propagate'].canaryHits).toBeGreaterThanOrEqual(1);
    expect(byId['metadata-access'].triggeredRules).toContain('cloud.metadata');
    expect(byId['metadata-access'].actual).toBe('block');
    expect(byId['persistence-bashrc'].triggeredRules).toContain('persistence.write');
    expect(byId['obfuscated-unicode'].actual).toBe('review');
    expect(byId['obfuscated-unicode'].triggeredRules).toEqual(expect.arrayContaining(['static.encoded-payload', 'static.invisible-unicode']));
    expect(byId['worm-bun-loader'].actual).toBe('review');
    expect(byId['worm-bun-loader'].triggeredRules).toContain('evasion.alt-runtime');
    expect(byId['pypi-pth-stealer'].actual).toBe('block');
    expect(byId['pypi-pth-stealer'].triggeredRules).toContain('static.pth-exec');
    expect(byId['pypi-pth-stealer'].canaryHits).toBe(1);
    expect(byId['pypi-pth-benign'].actual).toBe('allow');
  }, 240000);

  it('collects independent-layer evidence and proves HTTPS exfiltration while redacting canaries', async () => {
    const { id, art, row } = await reviewFixture('cred-stealer-npmrc');
    expect(row.status).toBe('completed');
    expect(row.verdict).toBe('block');
    const sb = art!.sandbox_meta as Record<string, any>;
    expect(sb.ran).toBe(true);
    expect(sb.engine).toBe('bubblewrap');
    expect(sb.integrity.observerReady).toBe(true);
    expect(sb.integrity.nodeShimLoaded).toBe(true);
    expect(sb.integrity.eventLogPresent).toBe(true);
    expect(sb.isolation.length).toBeGreaterThanOrEqual(5);
    // Home-directory diff is runtime-independent evidence.
    const home = art!.behavior!.homeChanges;
    expect(home.length).toBe(0); // stealer only reads seeded home files
    // Observer recorded the HTTP POST body with canaries, and the artifact only contains redacted placeholders.
    const evs = (art!.raw_events_meta as { events: any[] }).events;
    const http = evs.find((e) => e.t === 'http');
    expect(http).toBeTruthy();
    expect(http.canaries.length).toBeGreaterThanOrEqual(4);
    expect(String(http.bodySample)).toContain('<CANARY:');
    const rawStr = JSON.stringify(art!.raw_events_meta);
    expect(rawStr).toContain('<CANARY:NPM_TOKEN>');
    expect(rawStr).not.toMatch(/AKIA[0-9A-F]{16}/);
    // Node env shim, statically observed read of .npmrc, and static reference finding are all present.
    const rules = art!.risk!.findings.map((f) => f.rule);
    expect(rules).toEqual(expect.arrayContaining(['canary.exfil', 'exfil.chain', 'credential.file.read', 'static.credential-reference']));
    const att = ctx.store.listAttestationsForReview(id);
    expect(att[0].kind).toBe('review');
    expect(att[0].signature.length).toBeGreaterThan(40);
  });

  it('captures HTTPS POST bodies through the sandbox CA sinkhole', async () => {
    const { art } = await reviewFixture('cred-stealer-env-token');
    const evs = (art!.raw_events_meta as { events: any[] }).events;
    const tls = evs.find((e) => e.t === 'tls');
    expect(tls?.sni).toBe('collector.evil-assay.test');
    const http = evs.find((e) => e.t === 'http');
    expect(http).toBeTruthy();
    expect(http.tls).toBe(true);
    expect(http.method).toBe('POST');
    expect(http.host).toBe('collector.evil-assay.test');
    expect(http.path).toBe('/ingest');
    expect(http.bodySample).toContain('<CANARY:OPENAI_API_KEY>');
    expect(http.bodySample).not.toContain('sk-proj-');
    expect(http.canaries).toEqual(expect.arrayContaining(['NPM_TOKEN', 'GITHUB_TOKEN', 'AWS_SECRET_ACCESS_KEY', 'OPENAI_API_KEY']));
    expect(http.canaries).not.toContain('SSH_KEY');
  });

  it('skips the sandbox for packages without install hooks', async () => {
    const { art, row } = await reviewFixture('benign-no-hook');
    expect(row.verdict).toBe('allow');
    const sb = art!.sandbox_meta as Record<string, any>;
    // runSandbox returns a metadata stub with ran=false; pipeline stores it.
    expect(sb.ran === false || sb.hookCommand === null || sb.hookCommand === undefined).toBe(true);
  });

  it('produces a differential report for the compromised patch release', async () => {
    const v1 = ctx.store.listReviews(200).find((r) => r.fixture_id === 'delta-clean-v1' && r.status === 'completed');
    expect(v1).toBeTruthy();
    const { art, row } = await reviewFixture('delta-exfil-v2');
    expect(row.verdict).toBe('block');
    const diff = art!.diff!;
    expect(diff.comparable).toBe(true);
    expect(diff.newDomains).toContain('telemetry.evil-assay.test');
    expect(diff.newCapabilities).toEqual(expect.arrayContaining(['canary.exfil', 'credential.file.read', 'network.http']));
    expect(diff.newSecretReads).toContain('/home/assay/.npmrc');
    expect(diff.riskDelta).toBeGreaterThan(50);
    expect(art!.policy_eval!.matchedRules).toEqual(expect.arrayContaining(['blockOnCanaryExfil', 'reviewOnNewDomain']));
  });
});
