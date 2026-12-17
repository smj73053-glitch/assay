import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { nowIso } from './util.js';
import {
  BehaviorDiff,
  BehaviorDiff as DiffT,
  NormalizedBehavior,
  Policy,
  PolicyEval,
  ReviewRow,
  RiskReport,
  StaticReport,
  Verdict,
} from './types.js';

export const DEFAULT_POLICY: Policy = {
  version: 1,
  name: 'default',
  description:
    'Block proven credential theft, exfiltration, worm propagation and cloud metadata access. Escalate new network destinations, secret reads and obfuscation for human review.',
  rules: {
    blockOnCanaryExfil: true,
    blockOnSecretReadWithNetwork: true,
    blockOnPropagation: true,
    blockOnMetadataAccess: true,
    blockOnPersistence: true,
    reviewOnNewDomain: true,
    reviewOnSecretRead: true,
    reviewOnObfuscation: true,
    reviewOnAlternateRuntime: true,
    allowDomains: [
      'registry.npmjs.org',
      '*.npmjs.org',
      'registry.yarnpkg.com',
      'nodejs.org',
      '*.nodejs.org',
      'github.com',
      '*.github.com',
      'objects.githubusercontent.com',
      'pypi.org',
      'files.pythonhosted.org',
    ],
    maxRiskAllow: 24,
    maxRiskReview: 69,
  },
};

export interface ArtifactBundle {
  static_report: StaticReport | null;
  behavior: NormalizedBehavior | null;
  diff: BehaviorDiff | null;
  risk: RiskReport | null;
  policy_eval: PolicyEval | null;
  sandbox_meta: Record<string, unknown> | null;
  raw_events_meta: Record<string, unknown> | null;
  tarball_meta: Record<string, unknown> | null;
}

export interface AttestationRow {
  id: string;
  review_id: string;
  kind: 'review' | 'decision';
  issuer: string;
  payload_json: string;
  signature: string;
  created_at: string;
}

interface UserRow {
  id: string;
  username: string;
  password_hash: string;
  role: 'admin' | 'reviewer';
  created_at: string;
}

export class Store {
  db: DatabaseSync;

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
    this.migrate();
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('admin','reviewer')), created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        csrf_token TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS api_tokens (
        id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL, last_used_at TEXT
      );
      CREATE TABLE IF NOT EXISTS reviews (
        id TEXT PRIMARY KEY, created_by TEXT, source TEXT NOT NULL, ecosystem TEXT NOT NULL,
        package_name TEXT NOT NULL, version TEXT NOT NULL, compare_version TEXT, compare_review_id TEXT,
        status TEXT NOT NULL, stage TEXT NOT NULL DEFAULT 'queued', progress INTEGER NOT NULL DEFAULT 0,
        error TEXT, verdict TEXT, policy_verdict TEXT, risk_score INTEGER, canary_hits INTEGER NOT NULL DEFAULT 0,
        has_hook INTEGER NOT NULL DEFAULT 0, fixture_id TEXT, duration_ms INTEGER,
        created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_reviews_pkg ON reviews(package_name, version, status);
      CREATE INDEX IF NOT EXISTS idx_reviews_created ON reviews(created_at DESC);
      CREATE TABLE IF NOT EXISTS artifacts (
        review_id TEXT PRIMARY KEY REFERENCES reviews(id) ON DELETE CASCADE,
        static_json TEXT, behavior_json TEXT, diff_json TEXT, risk_json TEXT, policy_json TEXT,
        sandbox_meta_json TEXT, raw_events_meta_json TEXT, tarball_meta_json TEXT
      );
      CREATE TABLE IF NOT EXISTS decisions (
        id TEXT PRIMARY KEY, review_id TEXT NOT NULL REFERENCES reviews(id) ON DELETE CASCADE,
        actor TEXT NOT NULL, action TEXT NOT NULL, reason TEXT NOT NULL, created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS attestations (
        id TEXT PRIMARY KEY, review_id TEXT NOT NULL REFERENCES reviews(id) ON DELETE CASCADE,
        kind TEXT NOT NULL, issuer TEXT NOT NULL, payload_json TEXT NOT NULL, signature TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS policy (
        id INTEGER PRIMARY KEY CHECK(id = 1), json TEXT NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT
      );
      CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT, action TEXT NOT NULL,
        target TEXT, detail_json TEXT
      );
      CREATE TABLE IF NOT EXISTS validation_runs (
        id TEXT PRIMARY KEY, created_by TEXT, created_at TEXT NOT NULL, result_json TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS revoked_attestations (
        id TEXT PRIMARY KEY, revoked_at TEXT NOT NULL, revoked_by TEXT NOT NULL
      );
    `);
    const existing = this.db.prepare('SELECT json FROM policy WHERE id = 1').get() as { json: string } | undefined;
    if (!existing) {
      this.db
        .prepare('INSERT INTO policy (id, json, updated_at, updated_by) VALUES (1, ?, ?, ?)')
        .run(JSON.stringify(DEFAULT_POLICY, null, 2), nowIso(), 'system');
    }
    // Reviews that were mid-flight when the process stopped can never complete.
    this.db
      .prepare("UPDATE reviews SET status = 'failed', error = 'Interrupted by server restart', finished_at = ? WHERE status IN ('queued','running')")
      .run(nowIso());
  }

  close(): void {
    this.db.close();
  }

  // ---------- users & auth ----------
  countUsers(): number {
    return (this.db.prepare('SELECT COUNT(*) AS n FROM users').get() as { n: number }).n;
  }
  createUser(id: string, username: string, passwordHash: string, role: 'admin' | 'reviewer'): void {
    this.db.prepare('INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?,?,?,?,?)').run(id, username, passwordHash, role, nowIso());
  }
  getUserByUsername(username: string): UserRow | undefined {
    return this.db.prepare('SELECT * FROM users WHERE username = ?').get(username) as UserRow | undefined;
  }
  getUser(id: string): UserRow | undefined {
    return this.db.prepare('SELECT * FROM users WHERE id = ?').get(id) as UserRow | undefined;
  }
  listUsers(): { id: string; username: string; role: string; created_at: string }[] {
    return this.db.prepare('SELECT id, username, role, created_at FROM users ORDER BY created_at').all() as never;
  }

  createSession(tokenHash: string, userId: string, csrfToken: string, expiresAt: number): void {
    this.db.prepare('INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at, created_at) VALUES (?,?,?,?,?)').run(tokenHash, userId, csrfToken, expiresAt, nowIso());
  }
  getSession(tokenHash: string): { user_id: string; csrf_token: string; expires_at: number } | undefined {
    return this.db.prepare('SELECT user_id, csrf_token, expires_at FROM sessions WHERE token_hash = ?').get(tokenHash) as never;
  }
  deleteSession(tokenHash: string): void {
    this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
  }
  deleteExpiredSessions(): void {
    this.db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(Date.now());
  }

  createApiToken(id: string, userId: string, name: string, tokenHash: string): void {
    this.db.prepare('INSERT INTO api_tokens (id, user_id, name, token_hash, created_at) VALUES (?,?,?,?,?)').run(id, userId, name, tokenHash, nowIso());
  }
  findApiToken(tokenHash: string): { id: string; user_id: string; name: string; last_used_at: string | null } | undefined {
    return this.db.prepare('SELECT id, user_id, name, last_used_at FROM api_tokens WHERE token_hash = ?').get(tokenHash) as never;
  }
  touchApiToken(id: string): void {
    this.db.prepare('UPDATE api_tokens SET last_used_at = ? WHERE id = ?').run(nowIso(), id);
  }
  listApiTokens(): { id: string; user_id: string; name: string; created_at: string; last_used_at: string | null }[] {
    return this.db.prepare('SELECT id, user_id, name, created_at, last_used_at FROM api_tokens ORDER BY created_at DESC').all() as never;
  }
  deleteApiToken(id: string): void {
    this.db.prepare('DELETE FROM api_tokens WHERE id = ?').run(id);
  }

  // ---------- reviews ----------
  createReview(row: Omit<ReviewRow, 'status' | 'stage' | 'progress' | 'error' | 'verdict' | 'policy_verdict' | 'risk_score' | 'canary_hits' | 'has_hook' | 'duration_ms' | 'started_at' | 'finished_at'>): ReviewRow {
    this.db
      .prepare(
        `INSERT INTO reviews (id, created_by, source, ecosystem, package_name, version, compare_version, compare_review_id, fixture_id, created_at, status, stage, progress)
         VALUES (?,?,?,?,?,?,?,?,?,?, 'queued','queued',0)`
      )
      .run(row.id, row.created_by, row.source, row.ecosystem, row.package_name, row.version, row.compare_version, row.compare_review_id, row.fixture_id, row.created_at);
    return this.getReview(row.id)!;
  }
  updateReview(id: string, patch: Partial<ReviewRow>): void {
    const cols = Object.keys(patch).filter((k) => k !== 'id');
    if (!cols.length) return;
    const sql = `UPDATE reviews SET ${cols.map((c) => `${c} = ?`).join(', ')} WHERE id = ?`;
    this.db.prepare(sql).run(...cols.map((c) => (patch as Record<string, unknown>)[c] as never), id);
  }
  getReview(id: string): ReviewRow | undefined {
    return this.db.prepare('SELECT * FROM reviews WHERE id = ?').get(id) as ReviewRow | undefined;
  }
  listReviews(limit = 100, filter?: { packageName?: string; verdict?: string }): ReviewRow[] {
    const clauses: string[] = [];
    const params: (string | number)[] = [];
    if (filter?.packageName) {
      clauses.push('package_name = ?');
      params.push(filter.packageName);
    }
    if (filter?.verdict) {
      clauses.push('verdict = ?');
      params.push(filter.verdict);
    }
    const where = clauses.length ? 'WHERE ' + clauses.join(' AND ') : '';
    return this.db.prepare(`SELECT * FROM reviews ${where} ORDER BY created_at DESC LIMIT ?`).all(...params, limit) as never;
  }
  latestCompletedReview(packageName: string, version: string, excludeId?: string): ReviewRow | undefined {
    return this.db
      .prepare(
        `SELECT * FROM reviews WHERE package_name = ? AND version = ? AND status = 'completed' AND id != ? AND source != 'validation' ORDER BY finished_at DESC LIMIT 1`
      )
      .get(packageName, version, excludeId || '') as ReviewRow | undefined;
  }
  reviewStats(): { total: number; allow: number; review: number; block: number; completed: number; hooks: number; sandboxed: number } {
    const rows = this.db
      .prepare("SELECT verdict, COUNT(*) AS n FROM reviews WHERE status = 'completed' AND source != 'validation' GROUP BY verdict")
      .all() as { verdict: string | null; n: number }[];
    const out = { total: 0, allow: 0, review: 0, block: 0, completed: 0, hooks: 0, sandboxed: 0 };
    for (const r of rows) {
      out.completed += r.n;
      if (r.verdict === 'allow') out.allow = r.n;
      if (r.verdict === 'review') out.review = r.n;
      if (r.verdict === 'block') out.block = r.n;
    }
    out.total = out.completed;
    // Count hooks and sandboxed from completed reviews with artifacts
    const allCompleted = this.db
      .prepare("SELECT id FROM reviews WHERE status = 'completed' AND source != 'validation'")
      .all() as { id: string }[];
    for (const r of allCompleted) {
      const art = this.getArtifact(r.id);
      if (art?.static_report?.hasInstallHook) out.hooks++;
      if (art?.sandbox_meta?.ran) out.sandboxed++;
    }
    return out;
  }

  // ---------- artifacts ----------
  saveArtifact(reviewId: string, patch: Partial<ArtifactBundle>): void {
    const existing = this.getArtifactRow(reviewId);
    if (!existing) {
      this.db.prepare('INSERT INTO artifacts (review_id) VALUES (?)').run(reviewId);
    }
    const map: Record<string, string> = {
      static_report: 'static_json',
      behavior: 'behavior_json',
      diff: 'diff_json',
      risk: 'risk_json',
      policy_eval: 'policy_json',
      sandbox_meta: 'sandbox_meta_json',
      raw_events_meta: 'raw_events_meta_json',
      tarball_meta: 'tarball_meta_json',
    };
    for (const [key, col] of Object.entries(map)) {
      const v = (patch as Record<string, unknown>)[key];
      if (v !== undefined) {
        this.db.prepare(`UPDATE artifacts SET ${col} = ? WHERE review_id = ?`).run(JSON.stringify(v), reviewId);
      }
    }
  }
  private getArtifactRow(reviewId: string): Record<string, string | null> | undefined {
    return this.db.prepare('SELECT * FROM artifacts WHERE review_id = ?').get(reviewId) as never;
  }
  getArtifact(reviewId: string): ArtifactBundle | null {
    const row = this.getArtifactRow(reviewId) as Record<string, string | null> | undefined;
    if (!row) return null;
    const p = <T>(col: string | null): T | null => (col ? (JSON.parse(col) as T) : null);
    return {
      static_report: p(row.static_json),
      behavior: p(row.behavior_json),
      diff: p(row.diff_json),
      risk: p(row.risk_json),
      policy_eval: p(row.policy_json),
      sandbox_meta: p(row.sandbox_meta_json),
      raw_events_meta: p(row.raw_events_meta_json),
      tarball_meta: p(row.tarball_meta_json),
    };
  }

  // ---------- decisions, attestations, audit ----------
  addDecision(id: string, reviewId: string, actor: string, action: Verdict, reason: string): void {
    this.db.prepare('INSERT INTO decisions (id, review_id, actor, action, reason, created_at) VALUES (?,?,?,?,?,?)').run(id, reviewId, actor, action, reason, nowIso());
  }
  listDecisions(reviewId: string): { id: string; actor: string; action: string; reason: string; created_at: string }[] {
    return this.db.prepare('SELECT id, actor, action, reason, created_at FROM decisions WHERE review_id = ? ORDER BY created_at DESC').all(reviewId) as never;
  }
  addAttestation(id: string, reviewId: string, kind: 'review' | 'decision', issuer: string, payload: object, signature: string): void {
    this.db.prepare('INSERT INTO attestations (id, review_id, kind, issuer, payload_json, signature, created_at) VALUES (?,?,?,?,?,?,?)').run(id, reviewId, kind, issuer, JSON.stringify(payload), signature, nowIso());
  }
  listAttestations(limit = 100): AttestationRow[] {
    return this.db.prepare('SELECT * FROM attestations ORDER BY created_at DESC LIMIT ?').all(limit) as never;
  }
  listAttestationsForReview(reviewId: string): AttestationRow[] {
    return this.db.prepare('SELECT * FROM attestations WHERE review_id = ? ORDER BY created_at DESC').all(reviewId) as never;
  }
  addAudit(actor: string | null, action: string, target: string | null, detail?: unknown): void {
    this.db.prepare('INSERT INTO audit_log (ts, actor, action, target, detail_json) VALUES (?,?,?,?,?)').run(nowIso(), actor, action, target, detail ? JSON.stringify(detail) : null);
  }
  listAudit(limit = 200): { id: number; ts: string; actor: string | null; action: string; target: string | null; detail_json: string | null }[] {
    return this.db.prepare('SELECT * FROM audit_log ORDER BY id DESC LIMIT ?').all(limit) as never;
  }

  // ---------- policy ----------
  getPolicy(): Policy {
    const row = this.db.prepare('SELECT json FROM policy WHERE id = 1').get() as { json: string };
    return JSON.parse(row.json) as Policy;
  }
  setPolicy(policy: Policy, actor: string): void {
    this.db.prepare('UPDATE policy SET json = ?, updated_at = ?, updated_by = ? WHERE id = 1').run(JSON.stringify(policy, null, 2), nowIso(), actor);
  }
  policyMeta(): { updated_at: string; updated_by: string | null } {
    return this.db.prepare('SELECT updated_at, updated_by FROM policy WHERE id = 1').get() as never;
  }

  // ---------- validation ----------
  saveValidation(id: string, actor: string | null, result: unknown): void {
    this.db.prepare('INSERT INTO validation_runs (id, created_by, created_at, result_json) VALUES (?,?,?,?)').run(id, actor, nowIso(), JSON.stringify(result));
  }
  latestValidation(): { id: string; created_at: string; result: unknown } | null {
    const row = this.db.prepare('SELECT id, created_at, result_json FROM validation_runs ORDER BY created_at DESC LIMIT 1').get() as { id: string; created_at: string; result_json: string } | undefined;
    return row ? { id: row.id, created_at: row.created_at, result: JSON.parse(row.result_json) } : null;
  }

  // ---------- attestation revocation ----------
  listRevokedAttestations(): { id: string; revoked_at: string; revoked_by: string }[] {
    return this.db.prepare('SELECT id, revoked_at, revoked_by FROM revoked_attestations ORDER BY revoked_at DESC').all() as never;
  }
  getRevokedAttestation(id: string): { id: string; revoked_at: string; revoked_by: string } | undefined {
    return this.db.prepare('SELECT id, revoked_at, revoked_by FROM revoked_attestations WHERE id = ?').get(id) as never;
  }
  revokeAttestation(id: string, revokedBy: string): void {
    this.db.prepare('INSERT INTO revoked_attestations (id, revoked_at, revoked_by) VALUES (?,?,?)').run(id, nowIso(), revokedBy);
  }

  // ---------- dashboard aggregates ----------
  recentTrend(days = 14): { day: string; allow: number; review: number; block: number }[] {
    const rows = this.db
      .prepare(
        `SELECT substr(created_at, 1, 10) AS day, verdict, COUNT(*) AS n FROM reviews
         WHERE status = 'completed' AND source != 'validation' AND created_at >= datetime('now', ?)
         GROUP BY day, verdict ORDER BY day`
      )
      .all(`-${days} days`) as { day: string; verdict: string; n: number }[];
    const map = new Map<string, { day: string; allow: number; review: number; block: number }>();
    for (let i = days - 1; i >= 0; i--) {
      const d = new Date(Date.now() - i * 86400000).toISOString().slice(0, 10);
      map.set(d, { day: d, allow: 0, review: 0, block: 0 });
    }
    for (const r of rows) {
      const e = map.get(r.day) || { day: r.day, allow: 0, review: 0, block: 0 };
      if (r.verdict === 'allow' || r.verdict === 'review' || r.verdict === 'block') e[r.verdict] = r.n;
      map.set(r.day, e);
    }
    return [...map.values()].sort((a, b) => a.day.localeCompare(b.day));
  }
}
