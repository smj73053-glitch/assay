import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { TokenBucket, auditActor, guard } from '../auth.js';
import { validatePolicy } from '../analyzer/policy.js';
import { runValidation } from '../analyzer/validation.js';
import { edVerifyPayload } from '../crypto.js';
import type { AppContext } from '../context.js';
import type { SigningKey } from '../config.js';
import { listSigningKeys, createSigningKey, setActiveSigningKey } from '../config.js';
import { attestationOut, parsePayload } from './reviews.js';

export function registerGovernanceRoutes(app: FastifyInstance, ctx: AppContext): void {
  const { store, emitter } = ctx;
  const validationBucket = new TokenBucket(4, 0.02);
  let validationRunning = false;

  // ---------- public key & verification ----------
  app.get('/api/public-key', async () => ({
    algorithm: 'ed25519',
    keyId: ctx.activeKey.kid,
    publicKeys: ctx.signingKeys.map((k) => ({ kid: k.kid, publicKeyPem: k.publicKeyPem, active: k.active })),
    statementTypes: ['https://assay.local/attestation/review/v1', 'https://assay.local/attestation/decision/v1'],
  }));

  app.post('/api/verify', async (req, reply) => {
    const parsed = z.object({ payload: z.record(z.unknown()), signature: z.string().min(40).max(200) }).safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'validation', message: 'payload (object) and signature (base64) are required.' });
    const verified = edVerifyPayload(ctx.signingKeys, parsed.data.payload, parsed.data.signature);
    return reply.send({ valid: verified.valid, keyId: verified.kid });
  });

  // ---------- policy ----------
  app.get('/api/policy', { preHandler: guard(store) }, async () => ({
    policy: store.getPolicy(),
    meta: store.policyMeta(),
  }));

  app.put('/api/policy', { preHandler: guard(store, 'admin') }, async (req, reply) => {
    const result = validatePolicy(req.body);
    if (!result.ok) return reply.code(400).send({ error: 'validation', message: result.errors.join('; ') });
    store.setPolicy(result.policy, auditActor(req));
    store.addAudit(auditActor(req), 'policy.updated', 'policy', { name: result.policy.name });
    return reply.send({ policy: store.getPolicy(), meta: store.policyMeta() });
  });

  // ---------- attestations ----------
  app.get('/api/attestations', { preHandler: guard(store) }, async (req) => {
    const q = req.query as { limit?: string };
    const limit = Math.min(300, Math.max(1, Number(q.limit) || 100));
    const rows = store.listAttestations(limit).map((a) => attestationOut(a, ctx.signingKeys));
    return { attestations: rows, total: rows.length, keyId: 'assay-local' };
  });

  app.get('/api/attestations/:id', async (req, reply) => {
    const { id } = req.params as { id: string };
    if (!/^att_[a-f0-9]{20}$/.test(id)) return reply.code(400).send({ error: 'validation', message: 'Malformed attestation id.' });
    const row = store.db.prepare('SELECT * FROM attestations WHERE id = ?').get(id) as
      | { id: string; review_id: string; kind: string; issuer: string; payload_json: string; signature: string; created_at: string }
      | undefined;
    if (!row) return reply.code(404).send({ error: 'not_found', message: 'Attestation not found.' });
    // Portable public document that anyone can verify offline with the published key.
    return reply.send({
      ...attestationOut(row, ctx.signingKeys),
      publicKeys: ctx.signingKeys.map((k) => ({ kid: k.kid, publicKeyPem: k.publicKeyPem })),
      signatureAlgorithm: 'ed25519',
      canonicalization: 'sorted-key JSON (RFC 8785-compatible for these payloads)',
    });
  });

  // ---------- validation corpus ----------
  app.get('/api/validation/latest', { preHandler: guard(store) }, async () => {
    const latest = store.latestValidation();
    return {
      running: validationRunning,
      latest: latest ? { id: latest.id, createdAt: latest.created_at, result: latest.result } : null,
    };
  });

  app.post('/api/validation/run', { preHandler: guard(store, 'admin') }, async (req, reply) => {
    if (validationRunning) return reply.code(409).send({ error: 'busy', message: 'A validation run is already in progress.' });
    if (!validationBucket.take(req.authUser!.id)) {
      reply.header('retry-after', '60');
      return reply.code(429).send({ error: 'rate_limited', message: 'Validation runs are limited. Try again shortly.' });
    }
    validationRunning = true;
    const actor = auditActor(req);
    try {
      const result = await runValidation(ctx, actor);
      store.addAudit(actor, 'validation.completed', result.runId, { passed: result.passed, total: result.total, falsePositives: result.falsePositives, falseNegatives: result.falseNegatives });
      emitter.emit('validation', { type: 'completed', runId: result.runId });
      return reply.send({ result });
    } catch (err) {
      store.addAudit(actor, 'validation.failed', null, { error: err instanceof Error ? err.message : String(err) });
      return reply.code(500).send({ error: 'validation_failed', message: err instanceof Error ? err.message : 'Validation run failed.' });
    } finally {
      validationRunning = false;
    }
  });

  // ---------- audit log ----------
  app.get('/api/audit', { preHandler: guard(store, 'admin') }, async (req) => {
    const q = req.query as { limit?: string };
    const limit = Math.min(500, Math.max(1, Number(q.limit) || 150));
    return {
      entries: store.listAudit(limit).map((e) => ({ ...e, detail: e.detail_json ? parsePayload(e.detail_json) : null, detail_json: undefined })),
    };
  });

  // ---------- system health ----------
  app.get('/api/health', async () => ({
    ok: true,
    version: ctx.cfg.version,
    time: new Date().toISOString(),
    capabilities: ctx.capabilities(),
    registry: ctx.cfg.registryUrl,
  }));

  // ---------- Prometheus metrics ----------
  app.get('/api/metrics', async (_req, reply) => {
    const stats = store.reviewStats();
    const latestVal = store.latestValidation();
    const lines: string[] = [];
    const metric = (name: string, value: number, help: string, type: 'counter' | 'gauge' = 'counter', labels = '') => {
      lines.push(`# HELP ${name} ${help}`);
      lines.push(`# TYPE ${name} ${type}`);
      lines.push(`${name}${labels} ${value}`);
      lines.push('');
    };
    metric('assay_reviews_total', stats.total, 'Total completed reviews', 'counter');
    metric('assay_reviews_allow_total', stats.allow, 'Reviews with allow verdict', 'counter');
    metric('assay_reviews_review_total', stats.review, 'Reviews with review verdict', 'counter');
    metric('assay_reviews_block_total', stats.block, 'Reviews with block verdict', 'counter');
    metric('assay_reviews_completed_total', stats.completed, 'Total completed reviews', 'counter');
    metric('assay_reviews_hooks_total', stats.hooks, 'Reviews with install hooks observed', 'counter');
    metric('assay_reviews_sandboxed_total', stats.sandboxed, 'Reviews run in the sandbox', 'counter');
    if (latestVal?.result) {
      const r = latestVal.result as { total?: number; passed?: number; failed?: number; maliciousDetected?: number; maliciousTotal?: number; benignAllowed?: number; benignTotal?: number; falsePositives?: number; falseNegatives?: number };
      metric('assay_validation_runs_total', 1, 'Validation runs executed', 'counter', `{run_id="${latestVal.id}"}`);
      metric('assay_validation_total', r.total ?? 0, 'Validation fixtures total', 'gauge');
      metric('assay_validation_passed', r.passed ?? 0, 'Validation fixtures passed', 'gauge');
      metric('assay_validation_failed', r.failed ?? 0, 'Validation fixtures failed', 'gauge');
      metric('assay_validation_false_positives', r.falsePositives ?? 0, 'Validation false positives', 'gauge');
      metric('assay_validation_false_negatives', r.falseNegatives ?? 0, 'Validation false negatives', 'gauge');
    }
    const attRows = store.listAttestations(1000);
    metric('assay_attestations_total', attRows.length, 'Total attestations signed', 'counter');
    reply.type('text/plain; version=0.0.4; charset=utf-8');
    return reply.send(lines.join('\n') + '\n');
  });

  // ---------- signing key management ----------
  app.get('/api/keys', { preHandler: guard(store, 'admin') }, async () => {
    const keys = listSigningKeys(ctx.cfg);
    return {
      keys: keys.map((k) => ({ kid: k.kid, active: k.active, createdAt: k.createdAt })),
      activeKeyId: ctx.activeKey.kid,
    };
  });

  app.post('/api/keys', { preHandler: guard(store, 'admin') }, async (req, reply) => {
    const parsed = z.object({ kid: z.string().min(1).max(60).regex(/^[a-zA-Z0-9_-]+$/) }).safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'validation', message: 'kid is required (alphanumeric, dash, underscore only).' });
    try {
      const key = createSigningKey(ctx.cfg, parsed.data.kid);
      store.addAudit(auditActor(req), 'key.created', key.kid, { kid: key.kid });
      return reply.code(201).send({ kid: key.kid, createdAt: key.createdAt, active: key.active });
    } catch (err) {
      return reply.code(409).send({ error: 'key_exists', message: `Key ${parsed.data.kid} already exists.` });
    }
  });

  app.post('/api/keys/:kid/activate', { preHandler: guard(store, 'admin') }, async (req, reply) => {
    const { kid } = req.params as { kid: string };
    const key = setActiveSigningKey(ctx.cfg, kid);
    if (!key) return reply.code(404).send({ error: 'not_found', message: `Key ${kid} not found.` });
    ctx.activeKey = key;
    store.addAudit(auditActor(req), 'key.activated', key.kid, { kid: key.kid });
    return reply.send({ kid: key.kid, active: key.active });
  });

  // ---------- attestation revocation ----------
  app.get('/api/attestations/revoked', { preHandler: guard(store, 'admin') }, async () => {
    const rows = store.listRevokedAttestations();
    return { revoked: rows, total: rows.length };
  });

  app.post('/api/attestations/:id/revoke', { preHandler: guard(store, 'admin') }, async (req, reply) => {
    const { id } = req.params as { id: string };
    if (!/^att_[a-f0-9]{20}$/.test(id)) return reply.code(400).send({ error: 'validation', message: 'Malformed attestation id.' });
    const existing = store.getRevokedAttestation(id);
    if (existing) return reply.code(409).send({ error: 'already_revoked', message: `Attestation ${id} is already revoked.` });
    store.revokeAttestation(id, auditActor(req));
    return reply.send({ id, revoked: true });
  });
}
