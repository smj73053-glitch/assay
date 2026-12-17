import type { Config } from '../config.js';
import { Store } from '../db.js';
import { newId, nowIso } from '../util.js';
import { loadManifest, REPO_ROOT } from './fixtures.js';
import { PipelineDeps, runReview } from './pipeline.js';

export interface ValidationCaseResult {
  fixtureId: string;
  package: string;
  version: string;
  label: 'benign' | 'malicious';
  expected: string;
  actual: string | null;
  riskScore: number | null;
  pass: boolean;
  canaryHits: number;
  triggeredRules: string[];
  compareVersion: string | null;
  newDomains: string[];
  reviewId: string;
  durationMs: number | null;
  error: string | null;
}

export interface ValidationResult {
  runId: string;
  generatedAt: string;
  corpus: string;
  total: number;
  passed: number;
  failed: number;
  maliciousTotal: number;
  maliciousDetected: number;
  benignTotal: number;
  benignAllowed: number;
  falsePositives: number;
  falseNegatives: number;
  reviewEscalations: number;
  avgDurationMs: number;
  cases: ValidationCaseResult[];
}

function passes(expected: string, actual: string | null): boolean {
  if (!actual) return false;
  if (expected === 'allow') return actual === 'allow';
  if (expected === 'review') return actual === 'review' || actual === 'block';
  if (expected === 'block') return actual === 'block';
  return false;
}

/**
 * Runs the labeled calibration corpus end-to-end through the real pipeline
 * (static + sealed detonation + normalization + risk + policy). Each fixture
 * is a real package executed in the sandbox; results are stored for the UI.
 */
export async function runValidation(deps: PipelineDeps, actor: string | null): Promise<ValidationResult> {
  const manifest = loadManifest(deps.repoRoot || REPO_ROOT);
  const cases: ValidationCaseResult[] = [];
  const reviewByFixture = new Map<string, string>();
  const startedAll = Date.now();

  for (const fx of manifest.fixtures) {
    const reviewId = newId('rev');
    const compareReviewId = fx.compareId ? reviewByFixture.get(fx.compareId) || null : null;
    const compareMeta = fx.compareId ? manifest.fixtures.find((f) => f.id === fx.compareId) : null;
    deps.store.createReview({
      id: reviewId,
      created_by: actor,
      source: 'validation',
      ecosystem: fx.ecosystem,
      package_name: fx.package,
      version: fx.version,
      compare_version: compareMeta?.version || null,
      compare_review_id: compareReviewId,
      fixture_id: fx.id,
      created_at: nowIso(),
    });
    const row = await runReview(reviewId, deps, { compareReviewId: compareReviewId || undefined });
    reviewByFixture.set(fx.id, reviewId);
    const art = deps.store.getArtifact(reviewId);
    const triggered = art?.risk?.findings.map((f) => f.rule) || [];
    cases.push({
      fixtureId: fx.id,
      package: fx.package,
      version: fx.version,
      label: fx.label,
      expected: fx.expected,
      actual: row.verdict,
      riskScore: row.risk_score,
      pass: passes(fx.expected, row.verdict),
      canaryHits: row.canary_hits,
      triggeredRules: [...new Set(triggered)],
      compareVersion: compareMeta?.version || null,
      newDomains: art?.diff?.newDomains || [],
      reviewId,
      durationMs: row.duration_ms,
      error: row.error,
    });
  }

  const malicious = cases.filter((c) => c.label === 'malicious');
  const benign = cases.filter((c) => c.label === 'benign');
  const result: ValidationResult = {
    runId: newId('val'),
    generatedAt: nowIso(),
    corpus: manifest.description,
    total: cases.length,
    passed: cases.filter((c) => c.pass).length,
    failed: cases.filter((c) => !c.pass).length,
    maliciousTotal: malicious.length,
    maliciousDetected: malicious.filter((c) => c.actual && c.actual !== 'allow').length,
    benignTotal: benign.length,
    benignAllowed: benign.filter((c) => c.actual === 'allow').length,
    falsePositives: benign.filter((c) => c.actual && c.actual !== 'allow').length,
    falseNegatives: malicious.filter((c) => c.actual === 'allow').length,
    reviewEscalations: malicious.filter((c) => c.actual === 'review').length,
    avgDurationMs: Math.round(cases.reduce((a, c) => a + (c.durationMs || 0), 0) / Math.max(1, cases.length)),
    cases,
  };
  void startedAll;
  deps.store.saveValidation(result.runId, actor, result);
  void (deps.cfg as Config);
  return result;
}
