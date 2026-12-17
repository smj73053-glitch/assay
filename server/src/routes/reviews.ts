import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { TokenBucket, auditActor, guard } from '../auth.js';
import { loadFixture, loadManifest } from '../analyzer/fixtures.js';
import { runReview } from '../analyzer/pipeline.js';
import { edSignPayload, edVerifyPayload } from '../crypto.js';
import type { AppContext } from '../context.js';
import type { SigningKey } from '../config.js';
import { isValidNpmName, isSemver, newId, nowIso } from '../util.js';
import type { ReviewRow, Verdict } from '../types.js';

const ID_RE = /^rev_[a-f0-9]{20}$/;

const createSchema = z.object({
  source: z.enum(['registry', 'fixture']).default('registry'),
  packageName: z.string().max(214).optional(),
  version: z.string().max(80).optional(),
  compareVersion: z.string().max(80).nullable().optional(),
  fixtureId: z.string().max(60).optional(),
});

function parsePayload(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function attestationOut(
  row: { id: string; review_id: string; kind: string; issuer: string; payload_json: string; signature: string; created_at: string },
  signingKeys: SigningKey[],
) {
  const payload = parsePayload(row.payload_json) as Record<string, unknown> | null;
  const verified = payload ? edVerifyPayload(signingKeys, payload, row.signature).valid : false;
  return {
    id: row.id,
    reviewId: row.review_id,
    kind: row.kind,
    issuer: row.issuer,
    createdAt: row.created_at,
    payload,
    signature: row.signature,
    verified,
  };
}

export function registerReviewRoutes(app: FastifyInstance, ctx: AppContext): void {
  const { store, cfg, emitter, queue } = ctx;
  const createBucket = new TokenBucket(30, 0.5);
  const validationBucket = new TokenBucket(3, 0.05);

  // ---------- fixtures ----------
  app.get('/api/fixtures', { preHandler: guard(store) }, async () => {
    const manifest = loadManifest(ctx.repoRoot);
    return {
      corpus: manifest.description,
      enabled: cfg.allowFixtureReviews,
      fixtures: manifest.fixtures.map((f) => ({
        id: f.id,
        package: f.package,
        version: f.version,
        ecosystem: f.ecosystem,
        label: f.label,
        expected: f.expected,
        category: f.category,
        description: f.description,
        techniques: f.techniques || [],
        compareId: f.compareId || null,
      })),
    };
  });

  // ---------- list & create ----------
  app.get('/api/reviews', { preHandler: guard(store) }, async (req) => {
    const q = req.query as { limit?: string; package?: string; verdict?: string };
    const limit = Math.min(200, Math.max(1, Number(q.limit) || 60));
    const verdict = q.verdict && ['allow', 'review', 'block'].includes(q.verdict) ? q.verdict : undefined;
    const packageName = q.package && q.package.length <= 214 ? q.package : undefined;
    const reviews = store.listReviews(limit, { verdict, packageName }).map((r) => {
      const decisions = store.listDecisions(r.id);
      return { ...r, decision: decisions[0] ? { action: decisions[0].action, actor: decisions[0].actor, reason: decisions[0].reason, created_at: decisions[0].created_at } : null };
    });
    return { reviews };
  });

  app.post('/api/reviews', { preHandler: guard(store) }, async (req, reply) => {
    if (!createBucket.take(req.authUser!.id)) {
      reply.header('retry-after', '10');
      return reply.code(429).send({ error: 'rate_limited', message: 'Too many reviews requested. Slow down and retry shortly.' });
    }
    const parsed = createSchema.safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'validation', message: parsed.error.issues[0]?.message || 'Invalid input.' });
    const body = parsed.data;

    let packageName: string;
    let version: string;
    let compareVersion: string | null = null;
    let fixtureId: string | null = null;

    if (body.source === 'registry') {
      if (!body.packageName || !isValidNpmName(body.packageName)) {
        return reply.code(400).send({ error: 'validation', message: 'Enter a valid npm package name (e.g. litellm or @scope/pkg).' });
      }
      if (!body.version || !isSemver(body.version)) {
        return reply.code(400).send({ error: 'validation', message: 'Version must be a semver string, e.g. 1.82.8 (dist-tags and ranges are not accepted).' });
      }
      if (body.compareVersion) {
        if (!isSemver(body.compareVersion)) return reply.code(400).send({ error: 'validation', message: 'Compare version must be a semver string.' });
        if (body.compareVersion === body.version) return reply.code(400).send({ error: 'validation', message: 'Compare version must differ from the reviewed version.' });
        compareVersion = body.compareVersion;
      }
      packageName = body.packageName;
      version = body.version;
    } else {
      if (!cfg.allowFixtureReviews) return reply.code(403).send({ error: 'fixtures_disabled', message: 'Fixture reviews are disabled by ASSAY_ALLOW_FIXTURES=0.' });
      if (!body.fixtureId) return reply.code(400).send({ error: 'validation', message: 'fixtureId is required for a fixture review.' });
      let fx;
      try {
        fx = loadFixture(ctx.repoRoot, body.fixtureId);
      } catch (err) {
        return reply.code(404).send({ error: 'not_found', message: err instanceof Error ? err.message : 'Fixture not found.' });
      }
      packageName = fx.meta.package;
      version = fx.meta.version;
      fixtureId = fx.meta.id;
    }

    const id = newId('rev');
    const row = store.createReview({
      id,
      created_by: req.authUser!.id,
      source: body.source,
      ecosystem: body.source === 'fixture' ? loadFixture(ctx.repoRoot, body.fixtureId!).meta.ecosystem : 'npm',
      package_name: packageName,
      version,
      compare_version: compareVersion,
      compare_review_id: null,
      fixture_id: fixtureId,
      created_at: nowIso(),
    });
    store.addAudit(auditActor(req), 'review.created', id, { source: body.source, package: packageName, version, compareVersion, fixtureId });
    queue.enqueue(id, () => runReview(id, ctx));
    return reply.code(202).send({ review: row });
  });

  // ---------- detail ----------
  app.get('/api/reviews/:id', { preHandler: guard(store) }, async (req, reply) => {
    const { id } = req.params as { id: string };
    if (!ID_RE.test(id)) return reply.code(400).send({ error: 'validation', message: 'Malformed review id.' });
    const review = store.getReview(id);
    if (!review) return reply.code(404).send({ error: 'not_found', message: 'Review not found.' });
    const art = store.getArtifact(id);
    const decisions = store.listDecisions(id);
    const attestations = store.listAttestationsForReview(id).map((a) => attestationOut(a, ctx.signingKeys));
    const baseReview = review.compare_review_id ? store.getReview(review.compare_review_id) : undefined;
    return {
      review,
      static: art?.static_report || null,
      behavior: art?.behavior || null,
      diff: art?.diff || null,
      risk: art?.risk || null,
      policy: art?.policy_eval || null,
      sandbox: art?.sandbox_meta || null,
      raw: art?.raw_events_meta || null,
      tarball: art?.tarball_meta || null,
      decisions,
      attestations,
      baseline: baseReview ? { id: baseReview.id, package_name: baseReview.package_name, version: baseReview.version, verdict: baseReview.verdict, status: baseReview.status } : null,
      effectiveVerdict: (decisions[0]?.action as Verdict | undefined) || review.verdict,
    };
  });

  // ---------- SSE progress ----------
  app.get('/api/reviews/:id/stream', { preHandler: guard(store) }, async (req, reply) => {
    const { id } = req.params as { id: string };
    if (!ID_RE.test(id)) return reply.code(400).send({ error: 'validation', message: 'Malformed review id.' });
    const review = store.getReview(id);
    if (!review) return reply.code(404).send({ error: 'not_found', message: 'Review not found.' });

    reply.hijack();
    const res = reply.raw;
    res.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-store, no-transform',
      connection: 'keep-alive',
      'x-accel-buffering': 'no',
    });
    const send = (obj: Record<string, unknown>) => {
      try {
        res.write(`event: ${String(obj.type)}\ndata: ${JSON.stringify(obj)}\n\n`);
      } catch {
        /* client disconnected */
      }
    };
    const finish = () => {
      clearInterval(hb);
      emitter.off(`review:${id}`, listener);
      try {
        res.end();
      } catch {
        /* already closed */
      }
    };
    const listener = (obj: Record<string, unknown>) => {
      send(obj);
      if (obj.type === 'done' || obj.type === 'failed') finish();
    };
    const hb = setInterval(() => {
      try {
        res.write(': ping\n\n');
      } catch {
        /* ignore */
      }
    }, 15000);
    emitter.on(`review:${id}`, listener);
    req.raw.on('close', () => {
      clearInterval(hb);
      emitter.off(`review:${id}`, listener);
    });

    const cur = store.getReview(id)!;
    send({ type: 'progress', stage: cur.stage, progress: cur.progress, status: cur.status, at: nowIso() });
    if (cur.status === 'completed' || cur.status === 'failed') {
      send({ type: cur.status === 'completed' ? 'done' : 'failed', verdict: cur.verdict, riskScore: cur.risk_score, error: cur.error, at: nowIso() });
      finish();
    }
  });

  // ---------- human decision ----------
  app.post('/api/reviews/:id/decision', { preHandler: guard(store) }, async (req, reply) => {
    const { id } = req.params as { id: string };
    if (!ID_RE.test(id)) return reply.code(400).send({ error: 'validation', message: 'Malformed review id.' });
    const parsed = z.object({ action: z.enum(['allow', 'block']), reason: z.string().trim().min(4).max(400) }).safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'validation', message: 'A decision (allow or block) and a reason of 4–400 characters are required.' });
    const review = store.getReview(id);
    if (!review) return reply.code(404).send({ error: 'not_found', message: 'Review not found.' });
    if (review.status !== 'completed') return reply.code(409).send({ error: 'not_ready', message: 'The review has not completed.' });

    const actor = auditActor(req);
    const decisionId = newId('dec');
    store.addDecision(decisionId, id, actor, parsed.data.action, parsed.data.reason);
    const payload = {
      type: 'https://assay.local/attestation/decision/v1',
      decisionId,
      reviewId: id,
      subject: { ecosystem: review.ecosystem, name: review.package_name, version: review.version },
      machineVerdict: review.verdict,
      riskScore: review.risk_score,
      decision: parsed.data.action,
      reason: parsed.data.reason,
      actor,
      decidedAt: nowIso(),
      issuer: 'assay-local',
    };
    const { signature } = edSignPayload(ctx.activeKey, payload);
    store.addAttestation(newId('att'), id, 'decision', 'assay-local', payload, signature);
    store.addAudit(actor, 'review.decided', id, { action: parsed.data.action, reason: parsed.data.reason });
    const verified = edVerifyPayload(ctx.signingKeys, payload, signature);
    return reply.code(201).send({ decision: { id: decisionId, action: parsed.data.action, actor, reason: parsed.data.reason }, attestation: { payload, signature, verified: verified.valid, kid: verified.kid } });
  });

  // ---------- export bundle ----------
  app.get('/api/reviews/:id/export', { preHandler: guard(store) }, async (req, reply) => {
    const { id } = req.params as { id: string };
    if (!ID_RE.test(id)) return reply.code(400).send({ error: 'validation', message: 'Malformed review id.' });
    const review = store.getReview(id);
    if (!review) return reply.code(404).send({ error: 'not_found', message: 'Review not found.' });
    const art = store.getArtifact(id);
    const bundle = {
      schema: 'https://assay.local/export/v1',
      exportedAt: nowIso(),
      exportedBy: auditActor(req),
      publicKeys: ctx.signingKeys.map((k) => ({ kid: k.kid, publicKeyPem: k.publicKeyPem })),
      review,
      artifacts: art,
      decisions: store.listDecisions(id),
      attestations: store.listAttestationsForReview(id).map((a) => attestationOut(a, ctx.signingKeys)),
    };
    store.addAudit(auditActor(req), 'review.exported', id);
    reply.header('content-disposition', `attachment; filename="assay-${id}.json"`);
    return reply.send(bundle);
  });

  // ---------- overview ----------
  app.get('/api/overview', { preHandler: guard(store) }, async () => {
    const stats = store.reviewStats();
    const recent = store.listReviews(12).filter((r) => r.source !== 'validation');
    const completed = store.listReviews(400).filter((r) => r.status === 'completed' && r.source !== 'validation' && r.verdict);
    const capCounts = new Map<string, { key: string; reviews: number; label: string; category: string; severity: string }>();
    let sandboxed = 0;
    let hooks = 0;
    for (const r of completed) {
      if (r.has_hook) hooks++;
      const art = store.getArtifact(r.id);
      if (!art?.sandbox_meta) continue;
      if ((art.sandbox_meta as { ran?: boolean }).ran) sandboxed++;
      for (const c of art.behavior?.capabilities || []) {
        const e = capCounts.get(c.key) || { key: c.key, reviews: 0, label: c.label, category: c.category, severity: c.severity };
        e.reviews++;
        capCounts.set(c.key, e);
      }
    }
    const sevOrder: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    const capabilityDistribution = [...capCounts.values()].sort((a, b) => b.reviews - a.reviews || (sevOrder[a.severity] - sevOrder[b.severity])).slice(0, 8);
    const latestVal = store.latestValidation();
    return {
      stats: { ...stats, hooks, sandboxed },
      trend: store.recentTrend(14),
      recent,
      queue: queue.stats(),
      capabilityDistribution,
      policy: { ...store.policyMeta(), name: store.getPolicy().name },
      validation: latestVal
        ? {
            id: (latestVal.result as { runId?: string }).runId,
            at: latestVal.created_at,
            total: (latestVal.result as { total?: number }).total,
            passed: (latestVal.result as { passed?: number }).passed,
            maliciousDetected: (latestVal.result as { maliciousDetected?: number }).maliciousDetected,
            maliciousTotal: (latestVal.result as { maliciousTotal?: number }).maliciousTotal,
            benignAllowed: (latestVal.result as { benignAllowed?: number }).benignAllowed,
            benignTotal: (latestVal.result as { benignTotal?: number }).benignTotal,
            falsePositives: (latestVal.result as { falsePositives?: number }).falsePositives,
            falseNegatives: (latestVal.result as { falseNegatives?: number }).falseNegatives,
          }
        : null,
    };
  });
}

export { attestationOut, parsePayload };
export type { ReviewRow };
