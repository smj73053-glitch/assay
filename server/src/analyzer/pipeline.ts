import { EventEmitter } from 'node:events';
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type { Config, SigningKey } from '../config.js';
import { edSignPayload } from '../crypto.js';
import { Store } from '../db.js';
import { acquireNpmRelease } from '../registry/npm.js';
import {
  BehaviorDiff,
  Finding,
  NormalizedBehavior,
  PolicyEval,
  ReviewRow,
  RiskReport,
  SandboxEvent,
  StaticReport,
  Verdict,
} from '../types.js';
import { canonicalJson, newId, nowIso, sha256Hex } from '../util.js';
import { buildDiff } from './diff.js';
import { normalizeBehavior } from './normalize.js';
import { evaluatePolicy } from './policy.js';
import { assessRisk, severityCounts } from './risk.js';
import { cleanupBox, runSandbox } from './sandbox.js';
import { analyzeStatic } from './static.js';
import { safeExtract, ArchiveRejected } from './tar.js';
import { loadFixture } from './fixtures.js';

export interface PipelineDeps {
  store: Store;
  cfg: Config;
  activeKey: SigningKey;
  emitter: EventEmitter;
  repoRoot: string;
}

const EVENT_KEEP = 600;

function progress(deps: PipelineDeps, reviewId: string, stage: string, pct: number): void {
  deps.store.updateReview(reviewId, { stage, progress: pct });
  deps.emitter.emit(`review:${reviewId}`, { type: 'progress', stage, progress: pct, at: nowIso() });
  deps.emitter.emit('reviews', { type: 'updated', reviewId, stage, progress: pct });
}

function redact(text: string, canaries: { label: string; value: string }[]): string {
  let out = text;
  for (const c of canaries) {
    if (c.value && c.value.length >= 8) out = out.split(c.value).join(`<CANARY:${c.label}>`);
  }
  return out;
}

function compactEvent(ev: SandboxEvent): SandboxEvent {
  const out: SandboxEvent = { src: String(ev.src || 'unknown'), t: String(ev.t || 'unknown') };
  for (const k of ['ts', 'host', 'port', 'path', 'method', 'cmd', 'args', 'key', 'via', 'bodyLen', 'bodySample', 'canaries', 'sni', 'tls', 'servername', 'argv', 'qtype', 'authHeaderPresent', 'code']) {
    if (ev[k] !== undefined) out[k] = ev[k];
  }
  return out;
}

export async function runReview(reviewId: string, deps: PipelineDeps, opts: { compareReviewId?: string } = {}): Promise<ReviewRow> {
  const { store, cfg } = deps;
  const review = store.getReview(reviewId);
  if (!review) throw new Error(`Review not found: ${reviewId}`);
  const started = Date.now();
  store.updateReview(reviewId, { status: 'running', started_at: nowIso(), stage: 'acquire', progress: 5, error: null });
  deps.emitter.emit(`review:${reviewId}`, { type: 'progress', stage: 'acquire', progress: 5, at: nowIso() });

  const runDir = resolve(cfg.dataDir, 'runs', reviewId);
  const pkgDir = join(runDir, 'pkg');
  const boxDir = join(runDir, 'box');
  mkdirSync(runDir, { recursive: true, mode: 0o700 });
  mkdirSync(pkgDir, { recursive: true, mode: 0o700 });

  try {
    // ---------- 1. acquire ----------
    let tarballMeta: Record<string, unknown> = {};
    if (review.source === 'registry') {
      const dest = join(runDir, 'download.tgz');
      const rel = await acquireNpmRelease(review.package_name, review.version, cfg, dest);
      tarballMeta = {
        registry: cfg.registryUrl,
        integrity: rel.integrity,
        shasum: rel.shasum,
        tarballSha256: rel.tarballSha256,
        tarballBytes: rel.tarballBytes,
        publishedAt: rel.publishedAt,
        maintainers: rel.maintainers,
        license: rel.license,
        deprecated: rel.deprecated,
        repository: rel.repository,
        unpackedSize: rel.unpackedSize,
      };
      progress(deps, reviewId, 'verified tarball · extracting', 14);
      await safeExtract(dest, pkgDir, { strip: 1, gzip: true });
      try {
        rmSync(dest, { force: true });
      } catch {
        /* ignore */
      }
    } else if (review.fixture_id) {
      const fixture = loadFixture(deps.repoRoot, review.fixture_id);
      cpSync(fixture.dir, pkgDir, { recursive: true });
      tarballMeta = { fixtureId: review.fixture_id, fixtureLabel: fixture.meta.label, expected: fixture.meta.expected, note: 'Local calibration fixture; not fetched from a public registry.' };
    } else {
      throw new Error('Review has no acquisition source');
    }
    if (review.ecosystem === 'npm') {
      const pkgJsonPath = join(pkgDir, 'package.json');
      let raw: string;
      try {
        raw = readFileSync(pkgJsonPath, 'utf8');
      } catch {
        throw new Error('Package has no package.json at its root.');
      }
      let pj: { name?: string; version?: string };
      try {
        pj = JSON.parse(raw) as { name?: string; version?: string };
      } catch {
        throw new Error('Extracted package.json is not valid JSON');
      }
      if (pj.name && review.source === 'registry' && pj.name.toLowerCase() !== review.package_name.toLowerCase()) {
        throw new Error(`Tarball package name (${pj.name}) does not match requested package (${review.package_name})`);
      }
      if (pj.version && review.source === 'registry' && pj.version !== review.version) {
        throw new Error(`Tarball version (${pj.version}) does not match requested version (${review.version})`);
      }
      if (pj.name && review.source !== 'registry') store.updateReview(reviewId, { package_name: pj.name, version: pj.version || review.version });
    }

    // ---------- 2. static analysis ----------
    progress(deps, reviewId, 'static analysis', 26);
    const staticReport: StaticReport = analyzeStatic(pkgDir, review.ecosystem);
    store.saveArtifact(reviewId, { static_report: staticReport, tarball_meta: tarballMeta });
    store.updateReview(reviewId, { has_hook: staticReport.hasInstallHook ? 1 : 0 });

    // ---------- 3. detonation ----------
    progress(deps, reviewId, staticReport.hasInstallHook ? 'detonating hook in sealed sandbox' : 'no hook — sandbox skipped', 42);
    const sandbox = await runSandbox({
      pkgDir,
      staticReport,
      packageName: review.package_name,
      packageVersion: review.version,
      boxDir,
      timeoutMs: cfg.sandboxTimeoutMs,
    });
    progress(deps, reviewId, 'normalizing observed behavior', 68);

    // ---------- 4. normalize ----------
    const canaries = sandbox.canaries;
    const safeEvents = sandbox.events.slice(0, EVENT_KEEP).map((e) => JSON.parse(redact(JSON.stringify(compactEvent(e)), canaries)) as SandboxEvent);
    const safeStdout = redact(sandbox.stdout, canaries);
    const safeStderr = redact(sandbox.stderr, canaries);
    const behavior: NormalizedBehavior = normalizeBehavior({
      events: sandbox.events,
      staticReport,
      integrity: sandbox.integrity,
      parseErrors: sandbox.parseErrors,
      homeChanges: sandbox.homeChanges,
      packageWrites: sandbox.packageWrites,
    });
    // Redact any canary values that reached recorded evidence strings.
    behavior.capabilities = JSON.parse(redact(JSON.stringify(behavior.capabilities), canaries));
    behavior.indicators = JSON.parse(redact(JSON.stringify(behavior.indicators), canaries));

    // ---------- 5. risk ----------
    progress(deps, reviewId, 'scoring findings', 78);
    const risk: RiskReport = assessRisk(staticReport, behavior, { timedOut: sandbox.timedOut, sandboxRan: sandbox.ran });

    // ---------- 6. differential ----------
    progress(deps, reviewId, 'diffing against baseline release', 85);
    let baseId = opts.compareReviewId || review.compare_review_id || undefined;
    if (!baseId && review.source === 'fixture' && review.fixture_id) {
      const meta = loadFixture(deps.repoRoot, review.fixture_id).meta;
      if (meta.compareId) {
        const row = store.db
          .prepare("SELECT id FROM reviews WHERE fixture_id = ? AND status = 'completed' AND id != ? ORDER BY finished_at DESC LIMIT 1")
          .get(meta.compareId, reviewId) as { id: string } | undefined;
        if (row) baseId = row.id;
      }
    }
    if (!baseId && review.compare_version) {
      baseId = store.latestCompletedReview(review.package_name, review.compare_version, reviewId)?.id;
    }
    if (!baseId) {
      const prior = store.latestCompletedReview(review.package_name, review.version, reviewId);
      if (prior && prior.source !== 'validation') baseId = prior.id;
    }
    let diff: BehaviorDiff;
    if (baseId) {
      const baseReview = store.getReview(baseId);
      const baseArt = baseReview ? store.getArtifact(baseId) : null;
      diff = buildDiff({
        current: behavior,
        currentRisk: risk,
        currentStatic: staticReport,
        base: baseReview && baseArt?.behavior
          ? { review: baseReview, behavior: baseArt.behavior, risk: baseArt.risk, staticReport: baseArt.static_report }
          : null,
      });
      store.updateReview(reviewId, { compare_review_id: baseId, compare_version: baseReview?.version || review.compare_version || null });
    } else {
      diff = buildDiff({ current: behavior, currentRisk: risk, currentStatic: staticReport, base: null });
    }

    // ---------- 7. policy ----------
    progress(deps, reviewId, 'evaluating policy', 91);
    const policy = store.getPolicy();
    const policyEval: PolicyEval = evaluatePolicy(policy, risk, behavior, diff, staticReport.findings);
    const verdict: Verdict = policyEval.verdict;

    store.saveArtifact(reviewId, {
      behavior,
      diff,
      risk,
      policy_eval: policyEval,
      raw_events_meta: {
        events: safeEvents,
        stdout: safeStdout.slice(0, 8000),
        stderr: safeStderr.slice(0, 8000),
        exitCode: sandbox.exitCode,
        timedOut: sandbox.timedOut,
        ran: sandbox.ran,
        reason: sandbox.reason,
      },
      sandbox_meta: {
        ...sandbox.sandboxMeta,
        durationMs: sandbox.durationMs,
        exitCode: sandbox.exitCode,
        timedOut: sandbox.timedOut,
        ran: sandbox.ran,
        reason: sandbox.reason,
        integrity: sandbox.integrity,
        parseErrors: sandbox.parseErrors,
        canaryLabels: canaries.map((c) => c.label),
      },
    });

    // ---------- 8. attestation ----------
    progress(deps, reviewId, 'signing review attestation', 96);
    const counts = severityCounts(risk.findings);
    const statement = {
      type: 'https://assay.local/attestation/review/v1',
      reviewId,
      subject: {
        ecosystem: review.ecosystem,
        name: store.getReview(reviewId)!.package_name,
        version: review.version,
        packageFingerprint: staticReport.fingerprint,
        tarballSha256: (tarballMeta.tarballSha256 as string) || null,
      },
      verdict,
      riskScore: risk.score,
      policyName: policy.name,
      policyVerdict: policyEval.policyVerdict,
      matchedRules: policyEval.matchedRules,
      severityCounts: counts,
      canaryExfil: behavior.indicators.canaryExfil,
      capabilitiesHash: sha256Hex(canonicalJson(behavior.capabilities.map((c) => c.key).sort())),
      diff: diff.comparable ? { baseVersion: diff.baseVersion, newCapabilities: diff.newCapabilities, newDomains: diff.newDomains, riskDelta: diff.riskDelta } : null,
      issuedAt: nowIso(),
      issuer: 'assay-local',
    };
    const { signature: signatureStr } = edSignPayload(deps.activeKey, statement);
    store.addAttestation(newId('att'), reviewId, 'review', 'assay-local', statement, signatureStr);

    const finishedAt = nowIso();
    store.updateReview(reviewId, {
      status: 'completed',
      stage: 'completed',
      progress: 100,
      verdict,
      policy_verdict: policyEval.policyVerdict,
      risk_score: risk.score,
      canary_hits: behavior.indicators.canaryLabels.length,
      has_hook: staticReport.hasInstallHook ? 1 : 0,
      finished_at: finishedAt,
      duration_ms: Date.now() - started,
      error: null,
    });
    deps.emitter.emit(`review:${reviewId}`, { type: 'done', verdict, riskScore: risk.score, at: finishedAt });
    deps.emitter.emit('reviews', { type: 'completed', reviewId, verdict });
    store.addAudit(review.created_by, 'review.completed', reviewId, { package: review.package_name, version: review.version, verdict, riskScore: risk.score });
    return store.getReview(reviewId)!;
  } catch (err) {
    const message = err instanceof ArchiveRejected ? `Archive rejected (${err.reason}): ${err.message}` : err instanceof Error ? err.message : String(err);
    store.updateReview(reviewId, { status: 'failed', stage: 'failed', error: message.slice(0, 500), finished_at: nowIso(), duration_ms: Date.now() - started });
    deps.emitter.emit(`review:${reviewId}`, { type: 'failed', error: message.slice(0, 500), at: nowIso() });
    deps.emitter.emit('reviews', { type: 'failed', reviewId, error: message.slice(0, 500) });
    store.addAudit(review.created_by, 'review.failed', reviewId, { package: review.package_name, version: review.version, error: message.slice(0, 300) });
    return store.getReview(reviewId)!;
  } finally {
    if (process.env.ASSAY_KEEP_RUNS !== '1') {
      cleanupBox(boxDir);
      try {
        rmSync(pkgDir, { recursive: true, force: true });
      } catch {
        /* ignore */
      }
    }
  }
}

/** Serializes reviews with bounded concurrency so sandbox runs cannot exhaust the host. */
export class ReviewQueue {
  private running = 0;
  private pending: { reviewId: string; run: () => Promise<unknown> }[] = [];
  constructor(private maxConcurrent = 2) {}

  enqueue(reviewId: string, run: () => Promise<unknown>): void {
    this.pending.push({ reviewId, run });
    this.drain();
  }
  private drain(): void {
    while (this.running < this.maxConcurrent && this.pending.length) {
      const job = this.pending.shift()!;
      this.running++;
      job
        .run()
        .catch((err) => console.error('[queue] review failed unexpectedly', job.reviewId, err))
        .finally(() => {
          this.running--;
          this.drain();
        });
    }
  }
  stats(): { running: number; pending: number } {
    return { running: this.running, pending: this.pending.length };
  }
}

void writeFileSync;
