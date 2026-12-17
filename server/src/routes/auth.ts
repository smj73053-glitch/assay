import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import {
  auditActor,
  createSession,
  guard,
  hashPassword,
  hashToken,
  LoginLimiter,
  passwordProblem,
  resolveAuth,
  SESSION_COOKIE,
  setSessionCookie,
  verifyPassword,
} from '../auth.js';
import type { AppContext } from '../context.js';
import { newId, nowIso, randomToken } from '../util.js';

const usernameSchema = z
  .string()
  .min(3)
  .max(40)
  .regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/, 'Username may contain letters, digits, dot, underscore and dash.');
const passwordSchema = z.string().min(12).max(200);
const loginSchema = z.object({ username: z.string().min(1).max(80), password: z.string().min(1).max(200) });
const roleSchema = z.enum(['admin', 'reviewer']);

export function registerAuthRoutes(app: FastifyInstance, ctx: AppContext): void {
  const { store, cfg } = ctx;
  const limiter = new LoginLimiter(8, 10 * 60 * 1000);
  const secureCookie = Boolean(cfg.publicUrl && cfg.publicUrl.startsWith('https://'));

  const statusPayload = (req: Parameters<typeof resolveAuth>[1]) => {
    const user = resolveAuth(store, req);
    return {
      setupRequired: store.countUsers() === 0,
      authenticated: Boolean(user),
      user: user || null,
      csrfToken: user && req.authMethod === 'session' ? req.csrfToken || null : null,
      version: cfg.version,
      sandbox: ctx.capabilities(),
    };
  };

  app.get('/api/auth/status', async (req) => statusPayload(req));

  app.post('/api/auth/setup', async (req, reply) => {
    if (store.countUsers() > 0) {
      return reply.code(409).send({ error: 'already_initialized', message: 'Assay is already set up. Sign in instead.' });
    }
    const body = (req.body || {}) as Record<string, unknown>;
    const parsed = z.object({ username: usernameSchema, password: passwordSchema }).safeParse(body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'validation', message: parsed.error.issues[0]?.message || 'Invalid input.' });
    }
    const pwProblem = passwordProblem(parsed.data.password);
    if (pwProblem) return reply.code(400).send({ error: 'weak_password', message: pwProblem });
    const id = newId('usr');
    store.createUser(id, parsed.data.username, hashPassword(parsed.data.password), 'admin');
    const sess = createSession(store, id);
    setSessionCookie(reply, sess.token, secureCookie);
    store.addAudit(parsed.data.username, 'auth.setup', id, { role: 'admin' });
    return reply.code(201).send({
      setupRequired: false,
      authenticated: true,
      user: { id, username: parsed.data.username, role: 'admin' as const },
      csrfToken: sess.csrfToken,
      version: cfg.version,
      sandbox: ctx.capabilities(),
    });
  });

  app.post('/api/auth/login', async (req, reply) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const parsed = loginSchema.safeParse(body);
    if (!parsed.success) return reply.code(400).send({ error: 'validation', message: 'Username and password are required.' });
    const key = `${req.ip}|${parsed.data.username.toLowerCase()}`;
    const limit = limiter.blocked(key);
    if (limit.blocked) {
      reply.header('retry-after', String(limit.retryAfterSec));
      return reply.code(429).send({ error: 'rate_limited', message: `Too many failed sign-in attempts. Try again in ${limit.retryAfterSec}s.` });
    }
    const user = store.getUserByUsername(parsed.data.username);
    // Always run a scrypt verify to keep timing similar whether or not the user exists.
    const stored = user?.password_hash || 'scrypt$16384$8$1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
    const ok = verifyPassword(parsed.data.password, stored) && Boolean(user);
    if (!ok || !user) {
      limiter.fail(key);
      store.addAudit(parsed.data.username.slice(0, 40), 'auth.login_failed', null);
      return reply.code(401).send({ error: 'invalid_credentials', message: 'Invalid username or password.' });
    }
    limiter.reset(key);
    const sess = createSession(store, user.id);
    setSessionCookie(reply, sess.token, secureCookie);
    store.addAudit(user.username, 'auth.login', user.id);
    return reply.send({
      setupRequired: false,
      authenticated: true,
      user: { id: user.id, username: user.username, role: user.role },
      csrfToken: sess.csrfToken,
      version: cfg.version,
      sandbox: ctx.capabilities(),
    });
  });

  app.post('/api/auth/logout', { preHandler: guard(store) }, async (req, reply) => {
    const raw = req.cookies?.[SESSION_COOKIE];
    if (raw) store.deleteSession(hashToken(raw));
    reply.clearCookie(SESSION_COOKIE, { path: '/' });
    store.addAudit(auditActor(req), 'auth.logout', req.authUser?.id || null);
    return reply.send({ ok: true });
  });

  // ---------- users (admin) ----------
  app.get('/api/users', { preHandler: guard(store, 'admin') }, async () => ({ users: store.listUsers() }));

  app.post('/api/users', { preHandler: guard(store, 'admin') }, async (req, reply) => {
    const parsed = z.object({ username: usernameSchema, password: passwordSchema, role: roleSchema }).safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'validation', message: parsed.error.issues[0]?.message || 'Invalid input.' });
    const pwProblem = passwordProblem(parsed.data.password);
    if (pwProblem) return reply.code(400).send({ error: 'weak_password', message: pwProblem });
    const { username, password, role } = parsed.data;
    if (store.getUserByUsername(username)) return reply.code(409).send({ error: 'conflict', message: 'Username already exists.' });
    const id = newId('usr');
    store.createUser(id, username, hashPassword(password), role);
    store.addAudit(auditActor(req), 'user.create', id, { username, role });
    return reply.code(201).send({ id, username, role, created_at: nowIso() });
  });

  app.delete('/api/users/:id', { preHandler: guard(store, 'admin') }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const target = store.getUser(id);
    if (!target) return reply.code(404).send({ error: 'not_found', message: 'User not found.' });
    if (target.id === req.authUser!.id) return reply.code(400).send({ error: 'self_delete', message: 'You cannot delete your own account.' });
    if (target.role === 'admin' && store.listUsers().filter((u) => u.role === 'admin').length <= 1) {
      return reply.code(400).send({ error: 'last_admin', message: 'At least one administrator must remain.' });
    }
    store.db.prepare('DELETE FROM users WHERE id = ?').run(id);
    store.addAudit(auditActor(req), 'user.delete', id, { username: target.username });
    return reply.send({ ok: true });
  });

  // ---------- API tokens ----------
  app.get('/api/tokens', { preHandler: guard(store) }, async (req) => {
    const isAdmin = req.authUser!.role === 'admin';
    return { tokens: store.listApiTokens().filter((t) => isAdmin || t.user_id === req.authUser!.id) };
  });

  app.post('/api/tokens', { preHandler: guard(store) }, async (req, reply) => {
    const parsed = z.object({ name: z.string().min(1).max(60) }).safeParse(req.body || {});
    if (!parsed.success) return reply.code(400).send({ error: 'validation', message: 'Token name is required (1–60 chars).' });
    const raw = `assay_${randomToken(36)}`;
    const id = newId('tok');
    store.createApiToken(id, req.authUser!.id, parsed.data.name, hashToken(raw));
    store.addAudit(auditActor(req), 'token.create', id, { name: parsed.data.name });
    // The raw token is shown exactly once.
    return reply.code(201).send({ id, name: parsed.data.name, token: raw, created_at: nowIso() });
  });

  app.delete('/api/tokens/:id', { preHandler: guard(store) }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const row = store.listApiTokens().find((t) => t.id === id);
    if (!row) return reply.code(404).send({ error: 'not_found', message: 'Token not found.' });
    if (req.authUser!.role !== 'admin' && row.user_id !== req.authUser!.id) {
      return reply.code(403).send({ error: 'forbidden', message: 'You can only revoke your own tokens.' });
    }
    store.deleteApiToken(id);
    store.addAudit(auditActor(req), 'token.revoke', id);
    return reply.send({ ok: true });
  });
}
