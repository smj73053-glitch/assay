import type { FastifyReply, FastifyRequest } from 'fastify';
import { timingSafeEqual } from 'node:crypto';
import { hashPassword, hashToken, passwordProblem, verifyPassword } from './crypto.js';
import { Store } from './db.js';
import { newId, nowIso, randomToken, safeEqual } from './util.js';

export type Role = 'admin' | 'reviewer';
export interface AuthUser {
  id: string;
  username: string;
  role: Role;
}

declare module 'fastify' {
  interface FastifyRequest {
    authUser?: AuthUser | null;
    authMethod?: 'session' | 'token' | null;
    csrfToken?: string | null;
  }
}

export const SESSION_COOKIE = 'assay_session';
export const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
export const ROLES: Role[] = ['admin', 'reviewer'];

export class LoginLimiter {
  private attempts = new Map<string, { count: number; resetAt: number }>();
  constructor(private max = 8, private windowMs = 10 * 60 * 1000) {}

  blocked(key: string): { blocked: boolean; retryAfterSec: number } {
    const e = this.attempts.get(key);
    if (!e) return { blocked: false, retryAfterSec: 0 };
    if (Date.now() > e.resetAt) {
      this.attempts.delete(key);
      return { blocked: false, retryAfterSec: 0 };
    }
    if (e.count >= this.max) return { blocked: true, retryAfterSec: Math.max(1, Math.ceil((e.resetAt - Date.now()) / 1000)) };
    return { blocked: false, retryAfterSec: 0 };
  }
  fail(key: string): void {
    const e = this.attempts.get(key);
    if (!e || Date.now() > e.resetAt) this.attempts.set(key, { count: 1, resetAt: Date.now() + this.windowMs });
    else e.count++;
    if (this.attempts.size > 5000) {
      // Bound memory: drop expired entries.
      const now = Date.now();
      for (const [k, v] of this.attempts) if (v.resetAt < now) this.attempts.delete(k);
    }
  }
  reset(key: string): void {
    this.attempts.delete(key);
  }
}

export class TokenBucket {
  private buckets = new Map<string, { tokens: number; last: number }>();
  constructor(private capacity: number, private refillPerSec: number) {}
  take(key: string, cost = 1): boolean {
    const now = Date.now();
    let b = this.buckets.get(key);
    if (!b) {
      b = { tokens: this.capacity, last: now };
      this.buckets.set(key, b);
    }
    b.tokens = Math.min(this.capacity, b.tokens + ((now - b.last) / 1000) * this.refillPerSec);
    b.last = now;
    if (b.tokens < cost) return false;
    b.tokens -= cost;
    if (this.buckets.size > 20000) {
      // Evict the least-recently-used third to bound memory under spoofed source addresses.
      const entries = [...this.buckets.entries()].sort((a, c) => a[1].last - c[1].last);
      for (let i = 0; i < Math.floor(entries.length / 3); i++) this.buckets.delete(entries[i][0]);
    }
    return true;
  }
}

export function createSession(store: Store, userId: string): { token: string; csrfToken: string; expiresAt: number } {
  const token = randomToken(32);
  const csrfToken = randomToken(24);
  const expiresAt = Date.now() + SESSION_TTL_MS;
  store.createSession(hashToken(token), userId, csrfToken, expiresAt);
  return { token, csrfToken, expiresAt };
}

export function sessionFromRequest(store: Store, req: FastifyRequest): AuthUser | null {
  const raw = req.cookies?.[SESSION_COOKIE];
  if (!raw || raw.length < 32 || raw.length > 200) return null;
  const sess = store.getSession(hashToken(raw));
  if (!sess) return null;
  if (sess.expires_at < Date.now()) {
    store.deleteSession(hashToken(raw));
    return null;
  }
  const user = store.getUser(sess.user_id);
  if (!user) return null;
  req.csrfToken = sess.csrf_token;
  req.authMethod = 'session';
  return { id: user.id, username: user.username, role: user.role };
}

export function bearerFromRequest(store: Store, req: FastifyRequest): AuthUser | null {
  const h = req.headers.authorization;
  if (!h || !h.startsWith('Bearer ')) return null;
  const raw = h.slice(7).trim();
  if (!/^assay_[A-Za-z0-9_-]{32,80}$/.test(raw)) return null;
  const row = store.findApiToken(hashToken(raw));
  if (!row) return null;
  const user = store.getUser(row.user_id);
  if (!user) return null;
  // Throttle last_used_at writes to once per minute per token.
  if (!row.last_used_at || Date.now() - Date.parse(row.last_used_at) > 60_000) store.touchApiToken(row.id);
  req.authMethod = 'token';
  req.authUser = { id: user.id, username: user.username, role: user.role };
  return req.authUser;
}

/** Resolves identity from API bearer token or session cookie. Never throws. */
export function resolveAuth(store: Store, req: FastifyRequest): AuthUser | null {
  const token = bearerFromRequest(store, req);
  if (token) return token;
  return sessionFromRequest(store, req);
}

export function csrfValid(req: FastifyRequest): boolean {
  if (req.authMethod !== 'session') return true; // Bearer tokens are not ambient credentials.
  const header = req.headers['x-assay-csrf'];
  if (typeof header !== 'string' || !req.csrfToken) return false;
  if (header.length !== req.csrfToken.length) return false;
  try {
    return timingSafeEqual(Buffer.from(header), Buffer.from(req.csrfToken));
  } catch {
    return false;
  }
}

export function setSessionCookie(reply: FastifyReply, token: string, secure: boolean): void {
  reply.setCookie(SESSION_COOKIE, token, {
    httpOnly: true,
    sameSite: 'strict',
    secure,
    path: '/',
    maxAge: Math.floor(SESSION_TTL_MS / 1000),
  });
}

export function auditActor(req: FastifyRequest): string {
  if (!req.authUser) return 'anonymous';
  return req.authMethod === 'token' ? `${req.authUser.username} (token)` : req.authUser.username;
}

/** Pre-handler factory enforcing authentication and optional role, writing the error itself. */
export function guard(store: Store, role?: Role) {
  return async function preHandler(req: FastifyRequest, reply: FastifyReply): Promise<void> {
    const user = resolveAuth(store, req);
    if (!user) {
      reply.code(401).send({ error: 'authentication_required', message: 'Sign in or provide an API token.' });
      return reply;
    }
    req.authUser = user;
    if (role === 'admin' && user.role !== 'admin') {
      reply.code(403).send({ error: 'forbidden', message: 'Administrator role required.' });
      return reply;
    }
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) && !csrfValid(req)) {
      reply.code(403).send({ error: 'csrf_failed', message: 'Missing or invalid CSRF token.' });
      return reply;
    }
    return undefined;
  };
}

export { hashPassword, hashToken, passwordProblem, verifyPassword, newId, nowIso, randomToken, safeEqual };
