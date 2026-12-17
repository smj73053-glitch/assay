import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { FastifyInstance } from 'fastify';
import { buildApp } from '../src/app.js';
import type { AppContext } from '../src/context.js';
import { createContext } from '../src/index.js';

const ADMIN_PW = 'V7q!mZ2#pL9@xD4$';
const REVIEWER_PW = 'K4s#wP9!tR2@nB7$';

describe('HTTP API, authentication and authorization', () => {
  let ctx: AppContext;
  let app: FastifyInstance;
  let dataDir: string;
  let adminCookie = '';
  let adminCsrf = '';
  let reviewerCookie = '';
  let reviewerCsrf = '';
  let adminToken = '';
  let reviewerToken = '';

  const json = (cookie: string, csrf?: string) => ({
    ...(cookie ? { cookie } : {}),
    ...(csrf ? { 'x-assay-csrf': csrf } : {}),
    'content-type': 'application/json',
  });
  function sessionCookie(res: { cookies: { name: string; value: string }[] }): string {
    const c = res.cookies.find((x) => x.name === 'assay_session');
    return c ? `assay_session=${c.value}` : '';
  }

  beforeAll(async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'assay-api-'));
    const { ctx: c } = await createContext({ dataDir, sandboxTimeoutMs: 12000 });
    ctx = c;
    app = await buildApp(ctx, { webDir: null, rateLimit: false });
    await app.ready();
  });

  afterAll(async () => {
    await app.close();
    ctx.store.close();
    rmSync(dataDir, { recursive: true, force: true });
  });

  it('reports setup-required and security headers before any account exists', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/auth/status' });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({ setupRequired: true, authenticated: false, user: null });
    expect(res.headers['content-security-policy']).toContain("default-src 'self'");
    expect(res.headers['content-security-policy']).toContain("frame-ancestors 'none'");
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-frame-options']).toBe('DENY');
    expect(res.headers['cache-control']).toBe('no-store');

    const key = await app.inject({ method: 'GET', url: '/api/public-key' });
    expect(key.statusCode).toBe(200);
    expect(key.json().algorithm).toBe('ed25519');
    expect(key.json().keyId).toBe('key_1');
    expect(key.json().publicKeys).toHaveLength(1);
    expect(key.json().publicKeys[0].publicKeyPem).toContain('BEGIN PUBLIC KEY');
    expect(key.json().publicKeys[0].active).toBe(true);
  });

  it('creates the first administrator only once and enforces the password policy', async () => {
    const weak = await app.inject({ method: 'POST', url: '/api/auth/setup', headers: json(''), payload: JSON.stringify({ username: 'admin', password: 'password1234' }) });
    expect(weak.statusCode).toBe(400);
    expect(weak.json().error).toBe('weak_password');

    const badUser = await app.inject({ method: 'POST', url: '/api/auth/setup', headers: json(''), payload: JSON.stringify({ username: '../admin', password: ADMIN_PW }) });
    expect(badUser.statusCode).toBe(400);

    const setup = await app.inject({ method: 'POST', url: '/api/auth/setup', headers: json(''), payload: JSON.stringify({ username: 'admin', password: ADMIN_PW }) });
    expect(setup.statusCode).toBe(201);
    adminCookie = sessionCookie(setup);
    adminCsrf = setup.json().csrfToken;
    expect(adminCookie).toMatch(/^assay_session=/);
    expect(setup.json().user).toMatchObject({ username: 'admin', role: 'admin' });
    expect(setup.headers['set-cookie']).toMatch(/HttpOnly/i);
    expect(setup.headers['set-cookie']).toMatch(/SameSite=Strict/i);

    const again = await app.inject({ method: 'POST', url: '/api/auth/setup', headers: json(''), payload: JSON.stringify({ username: 'evil', password: 'Zz9!kL2@xP4#mN8$' }) });
    expect(again.statusCode).toBe(409);

    const status = await app.inject({ method: 'GET', url: '/api/auth/status', headers: { cookie: adminCookie } });
    expect(status.json()).toMatchObject({ setupRequired: false, authenticated: true });
    expect(status.json().user.username).toBe('admin');
  });

  it('rejects unauthenticated access to API resources', async () => {
    for (const [method, url] of [
      ['GET', '/api/overview'],
      ['GET', '/api/reviews'],
      ['GET', '/api/policy'],
      ['GET', '/api/attestations'],
      ['GET', '/api/users'],
      ['GET', '/api/audit'],
      ['POST', '/api/reviews'],
      ['POST', '/api/validation/run'],
      ['PUT', '/api/policy'],
    ] as const) {
      const res = await app.inject({ method, url, headers: { 'content-type': 'application/json' }, payload: method === 'GET' ? undefined : '{}' });
      expect(res.statusCode, `${method} ${url}`).toBe(401);
    }
    const badToken = await app.inject({ method: 'GET', url: '/api/overview', headers: { authorization: 'Bearer assay_notarealtoken_1234567890abcdefghijklmnop' } });
    expect(badToken.statusCode).toBe(401);
  });

  it('enforces CSRF tokens, same-origin and JSON content type on mutations', async () => {
    const noCsrf = await app.inject({
      method: 'POST',
      url: '/api/users',
      headers: { cookie: adminCookie, 'content-type': 'application/json' },
      payload: JSON.stringify({ username: 'dana', password: REVIEWER_PW, role: 'reviewer' }),
    });
    expect(noCsrf.statusCode).toBe(403);
    expect(noCsrf.json().error).toBe('csrf_failed');

    const wrongCsrf = await app.inject({
      method: 'POST',
      url: '/api/users',
      headers: { cookie: adminCookie, 'x-assay-csrf': 'x'.repeat(32), 'content-type': 'application/json' },
      payload: JSON.stringify({ username: 'dana', password: REVIEWER_PW, role: 'reviewer' }),
    });
    expect(wrongCsrf.statusCode).toBe(403);

    const crossOrigin = await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { ...json(''), origin: 'https://evil.example' },
      payload: JSON.stringify({ username: 'admin', password: ADMIN_PW }),
    });
    expect(crossOrigin.statusCode).toBe(403);
    expect(crossOrigin.json().error).toBe('bad_origin');

    const formPost = await app.inject({
      method: 'POST',
      url: '/api/auth/login',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: 'username=admin&password=x',
    });
    expect(formPost.statusCode).toBe(415);

    const badHost = await app.inject({ method: 'GET', url: '/api/auth/status', headers: { host: 'attacker.example' } });
    expect(badHost.statusCode).toBe(421);

    const created = await app.inject({
      method: 'POST',
      url: '/api/users',
      headers: json(adminCookie, adminCsrf),
      payload: JSON.stringify({ username: 'dana', password: REVIEWER_PW, role: 'reviewer' }),
    });
    expect(created.statusCode).toBe(201);
    expect(created.json()).toMatchObject({ username: 'dana', role: 'reviewer' });

    const dup = await app.inject({
      method: 'POST',
      url: '/api/users',
      headers: json(adminCookie, adminCsrf),
      payload: JSON.stringify({ username: 'dana', password: REVIEWER_PW, role: 'reviewer' }),
    });
    expect(dup.statusCode).toBe(409);
  });

  it('rate-limits repeated failed sign-ins but allows a valid login', async () => {
    for (let i = 0; i < 8; i++) {
      const bad = await app.inject({ method: 'POST', url: '/api/auth/login', headers: json(''), payload: JSON.stringify({ username: 'dana', password: 'wrong-password-123' }) });
      expect(bad.statusCode).toBe(401);
    }
    const blocked = await app.inject({ method: 'POST', url: '/api/auth/login', headers: json(''), payload: JSON.stringify({ username: 'dana', password: REVIEWER_PW }) });
    expect(blocked.statusCode).toBe(429);
    expect(blocked.headers['retry-after']).toBeTruthy();

    // A different account is not affected by dana's lockout.
    const reviewer = await app.inject({ method: 'POST', url: '/api/auth/login', headers: json(''), payload: JSON.stringify({ username: 'dana', password: REVIEWER_PW }) });
    void reviewer;
    const adminLogin = await app.inject({ method: 'POST', url: '/api/auth/login', headers: json(''), payload: JSON.stringify({ username: 'admin', password: ADMIN_PW }) });
    expect(adminLogin.statusCode).toBe(200);
    adminCookie = sessionCookie(adminLogin);
    adminCsrf = adminLogin.json().csrfToken;
  });

  it('issues API tokens and enforces role-based access control', async () => {
    const t1 = await app.inject({ method: 'POST', url: '/api/tokens', headers: json(adminCookie, adminCsrf), payload: JSON.stringify({ name: 'ci-admin' }) });
    expect(t1.statusCode).toBe(201);
    adminToken = t1.json().token;
    expect(adminToken).toMatch(/^assay_[A-Za-z0-9_-]{32,}$/);

    // Admin can create a token for the reviewer account directly in the store and log in the reviewer.
    const reviewer = ctx.store.getUserByUsername('dana')!;
    const { hashToken } = await import('../src/crypto.js');
    const rawReviewerToken = 'assay_' + 'R'.repeat(40);
    ctx.store.createApiToken('tok_reviewer_test', reviewer.id, 'ci-reviewer', hashToken(rawReviewerToken));
    reviewerToken = rawReviewerToken;

    const asAdmin = await app.inject({ method: 'GET', url: '/api/overview', headers: { authorization: `Bearer ${adminToken}` } });
    expect(asAdmin.statusCode).toBe(200);
    const asReviewer = await app.inject({ method: 'GET', url: '/api/reviews', headers: { authorization: `Bearer ${reviewerToken}` } });
    expect(asReviewer.statusCode).toBe(200);

    const reviewerPolicy = await app.inject({ method: 'PUT', url: '/api/policy', headers: { authorization: `Bearer ${reviewerToken}`, 'content-type': 'application/json' }, payload: JSON.stringify(ctx.store.getPolicy()) });
    expect(reviewerPolicy.statusCode).toBe(403);
    const reviewerAudit = await app.inject({ method: 'GET', url: '/api/audit', headers: { authorization: `Bearer ${reviewerToken}` } });
    expect(reviewerAudit.statusCode).toBe(403);
    const reviewerValidation = await app.inject({ method: 'POST', url: '/api/validation/run', headers: { authorization: `Bearer ${reviewerToken}`, 'content-type': 'application/json' }, payload: '{}' });
    expect(reviewerValidation.statusCode).toBe(403);

    const adminPolicy = await app.inject({ method: 'GET', url: '/api/policy', headers: { authorization: `Bearer ${adminToken}` } });
    expect(adminPolicy.statusCode).toBe(200);
    expect(adminPolicy.json().policy.name).toBe('default');
    expect(adminPolicy.json().policy.rules.blockOnCanaryExfil).toBe(true);

    // Admin cannot delete self or the last admin.
    const me = ctx.store.getUserByUsername('admin')!;
    const selfDelete = await app.inject({ method: 'DELETE', url: `/api/users/${me.id}`, headers: { authorization: `Bearer ${adminToken}` } });
    expect(selfDelete.statusCode).toBe(400);
  });

  it('validates policy updates strictly (admin only)', async () => {
    const policy = ctx.store.getPolicy();
    const invalid = await app.inject({
      method: 'PUT',
      url: '/api/policy',
      headers: { authorization: `Bearer ${adminToken}`, 'content-type': 'application/json' },
      payload: JSON.stringify({ ...policy, rules: { ...policy.rules, blockOnCanaryExfil: 'yes' } }),
    });
    expect(invalid.statusCode).toBe(400);
    expect(invalid.json().error).toBe('validation');

    const updated = { ...policy, rules: { ...policy.rules, maxRiskAllow: 20 } };
    const ok = await app.inject({ method: 'PUT', url: '/api/policy', headers: { authorization: `Bearer ${adminToken}`, 'content-type': 'application/json' }, payload: JSON.stringify(updated) });
    expect(ok.statusCode).toBe(200);
    expect(ok.json().policy.rules.maxRiskAllow).toBe(20);
    // Restore defaults for later tests.
    await app.inject({ method: 'PUT', url: '/api/policy', headers: { authorization: `Bearer ${adminToken}`, 'content-type': 'application/json' }, payload: JSON.stringify(policy) });
  });

  it('validates review creation input and guards against traversal ids', async () => {
    const cases: [string, string, number][] = [
      ['https://registry.npmjs.org/evil', JSON.stringify({ source: 'registry', packageName: '../etc/passwd', version: '1.0.0' }), 400],
      ['https://registry.npmjs.org/evil', JSON.stringify({ source: 'registry', packageName: 'lodash', version: 'latest' }), 400],
      ['https://registry.npmjs.org/evil', JSON.stringify({ source: 'registry', packageName: 'lodash', version: '4.17.21', compareVersion: '4.17.21' }), 400],
      ['https://registry.npmjs.org/evil', JSON.stringify({ source: 'fixture', fixtureId: 'does-not-exist' }), 404],
      ['https://registry.npmjs.org/evil', JSON.stringify({ source: 'other' }), 400],
    ];
    for (const [url, payload, code] of cases) {
      const res = await app.inject({ method: 'POST', url: '/api/reviews', headers: { authorization: `Bearer ${reviewerToken}`, 'content-type': 'application/json' }, payload });
      expect(res.statusCode, payload).toBe(code);
    }
    const badId = await app.inject({ method: 'GET', url: '/api/reviews/..%2F..%2Fetc%2Fpasswd', headers: { authorization: `Bearer ${reviewerToken}` } });
    expect([400, 404]).toContain(badId.statusCode);
    const missing = await app.inject({ method: 'GET', url: '/api/reviews/rev_00000000000000000000', headers: { authorization: `Bearer ${reviewerToken}` } });
    expect(missing.statusCode).toBe(404);
    const badAtt = await app.inject({ method: 'GET', url: '/api/attestations/not-an-id' });
    expect(badAtt.statusCode).toBe(400);
  });

  it('runs a fixture review end-to-end and signs review + decision attestations', async () => {
    const created = await app.inject({
      method: 'POST',
      url: '/api/reviews',
      headers: { authorization: `Bearer ${reviewerToken}`, 'content-type': 'application/json' },
      payload: JSON.stringify({ source: 'fixture', fixtureId: 'cred-stealer-npmrc' }),
    });
    expect(created.statusCode).toBe(202);
    const id = created.json().review.id as string;
    expect(id).toMatch(/^rev_[a-f0-9]{20}$/);

    let detail: any = null;
    for (let i = 0; i < 120; i++) {
      await new Promise((r) => setTimeout(r, 250));
      const res = await app.inject({ method: 'GET', url: `/api/reviews/${id}`, headers: { authorization: `Bearer ${reviewerToken}` } });
      detail = res.json();
      if (detail.review.status === 'completed' || detail.review.status === 'failed') break;
    }
    expect(detail.review.status).toBe('completed');
    expect(detail.review.verdict).toBe('block');
    expect(detail.review.canary_hits).toBeGreaterThanOrEqual(4);
    expect(detail.effectiveVerdict).toBe('block');
    expect(detail.attestations).toHaveLength(1);
    expect(detail.attestations[0].kind).toBe('review');
    expect(detail.attestations[0].verified).toBe(true);
    expect(detail.attestations[0].payload.subject).toMatchObject({ name: 'assay-fixture-cred-stealer', version: '2.0.0' });
    expect(detail.attestations[0].payload.verdict).toBe('block');
    expect(detail.behavior.indicators.canaryLabels).toEqual(expect.arrayContaining(['NPM_TOKEN', 'GITHUB_TOKEN']));
    expect(detail.risk.findings[0].severity).toBe('critical');

    // A reviewer records a human decision with a signed decision attestation.
    const noReason = await app.inject({ method: 'POST', url: `/api/reviews/${id}/decision`, headers: { authorization: `Bearer ${reviewerToken}`, 'content-type': 'application/json' }, payload: JSON.stringify({ action: 'block', reason: 'x' }) });
    expect(noReason.statusCode).toBe(400);
    const decision = await app.inject({ method: 'POST', url: `/api/reviews/${id}/decision`, headers: { authorization: `Bearer ${reviewerToken}`, 'content-type': 'application/json' }, payload: JSON.stringify({ action: 'block', reason: 'Confirmed canary exfiltration of npm and GitHub tokens; deny install scripts.' }) });
    expect(decision.statusCode).toBe(201);
    expect(decision.json().attestation.verified).toBe(true);
    expect(decision.json().attestation.payload.decision).toBe('block');

    const after = await app.inject({ method: 'GET', url: `/api/reviews/${id}`, headers: { authorization: `Bearer ${reviewerToken}` } });
    expect(after.json().decisions).toHaveLength(1);
    expect(after.json().attestations).toHaveLength(2);
    expect(after.json().attestations.some((a: any) => a.kind === 'decision' && a.verified)).toBe(true);

    // Public verification endpoint validates the statement and rejects tampering.
    const stmt = after.json().attestations.find((a: any) => a.kind === 'review');
    const ok = await app.inject({ method: 'POST', url: '/api/verify', headers: { 'content-type': 'application/json' }, payload: JSON.stringify({ payload: stmt.payload, signature: stmt.signature }) });
    expect(ok.statusCode).toBe(200);
    expect(ok.json().valid).toBe(true);
    const tampered = { ...stmt.payload, verdict: 'allow' };
    const bad = await app.inject({ method: 'POST', url: '/api/verify', headers: { 'content-type': 'application/json' }, payload: JSON.stringify({ payload: tampered, signature: stmt.signature }) });
    expect(bad.json().valid).toBe(false);

    // Portable attestation document embeds the public key for offline verification.
    const doc = await app.inject({ method: 'GET', url: `/api/attestations/${stmt.id}` });
    expect(doc.statusCode).toBe(200);
    expect(doc.json().publicKeys).toHaveLength(1);
    expect(doc.json().publicKeys[0].publicKeyPem).toContain('BEGIN PUBLIC KEY');
    expect(doc.json().verified).toBe(true);

    // Export bundle contains review, artifacts and signatures, and is downloadable.
    const exp = await app.inject({ method: 'GET', url: `/api/reviews/${id}/export`, headers: { authorization: `Bearer ${reviewerToken}` } });
    expect(exp.statusCode).toBe(200);
    expect(exp.headers['content-disposition']).toContain(`assay-${id}.json`);
    const bundle = exp.json();
    expect(bundle.review.id).toBe(id);
    expect(bundle.artifacts.risk.verdict).toBe('block');
    expect(bundle.attestations.every((a: any) => a.verified)).toBe(true);

    // Replay of the SSE stream for a finished review yields the progress + done events.
    const sse = await app.inject({ method: 'GET', url: `/api/reviews/${id}/stream`, headers: { authorization: `Bearer ${reviewerToken}` } });
    expect(sse.statusCode).toBe(200);
    expect(sse.headers['content-type']).toContain('text/event-stream');
    expect(sse.body).toContain('event: progress');
    expect(sse.body).toContain('event: done');

    // Overview aggregates for dashboard consumption.
    const overview = await app.inject({ method: 'GET', url: '/api/overview', headers: { authorization: `Bearer ${reviewerToken}` } });
    expect(overview.statusCode).toBe(200);
    expect(overview.json().stats.total).toBeGreaterThanOrEqual(1);
    expect(overview.json().trend).toHaveLength(14);
    expect(overview.json().capabilityDistribution.some((c: any) => c.key === 'canary.exfil')).toBe(true);
    expect(overview.json().stats.hooks).toBeGreaterThanOrEqual(1);

    // Audit log captured the workflow.
    const audit = await app.inject({ method: 'GET', url: '/api/audit', headers: { authorization: `Bearer ${adminToken}` } });
    const actions = audit.json().entries.map((e: any) => e.action);
    expect(actions).toEqual(expect.arrayContaining(['review.created', 'review.completed', 'review.decided', 'review.exported']));

    // Tokens can be listed and revoked; the revoked token stops working.
    const tokens = await app.inject({ method: 'GET', url: '/api/tokens', headers: { authorization: `Bearer ${reviewerToken}` } });
    const own = tokens.json().tokens.find((t: any) => t.id === 'tok_reviewer_test');
    expect(own).toBeTruthy();
    expect(JSON.stringify(tokens.json())).not.toContain(reviewerToken);
    const revokeOther = await app.inject({ method: 'DELETE', url: '/api/tokens/tok_admin_unknown', headers: { authorization: `Bearer ${reviewerToken}` } });
    expect(revokeOther.statusCode).toBe(404);
    const revokeOwn = await app.inject({ method: 'DELETE', url: '/api/tokens/tok_reviewer_test', headers: { authorization: `Bearer ${reviewerToken}` } });
    expect(revokeOwn.statusCode).toBe(200);
    const afterRevoke = await app.inject({ method: 'GET', url: '/api/reviews', headers: { authorization: `Bearer ${reviewerToken}` } });
    expect(afterRevoke.statusCode).toBe(401);
  });

  it('rejects decisions on reviews that are not completed', async () => {
    const row = ctx.store.createReview({ id: 'rev_aaaaaaaaaaaaaaaaaaaa', created_by: null, source: 'fixture', ecosystem: 'npm', package_name: 'x', version: '1.0.0', compare_version: null, compare_review_id: null, fixture_id: null, created_at: new Date().toISOString() });
    const res = await app.inject({ method: 'POST', url: `/api/reviews/${row.id}/decision`, headers: { authorization: `Bearer ${adminToken}`, 'content-type': 'application/json' }, payload: JSON.stringify({ action: 'allow', reason: 'not finished yet' }) });
    expect(res.statusCode).toBe(409);
    ctx.store.updateReview(row.id, { status: 'failed', error: 'test cleanup' });
  });

  it('logs out and clears the session', async () => {
    const res = await app.inject({ method: 'POST', url: '/api/auth/logout', headers: json(adminCookie, adminCsrf), payload: '{}' });
    expect(res.statusCode).toBe(200);
    const stale = await app.inject({ method: 'GET', url: '/api/overview', headers: { cookie: adminCookie } });
    expect(stale.statusCode).toBe(401);
  });
});
