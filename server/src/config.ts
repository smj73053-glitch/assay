import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { generateKeyPairSync } from 'node:crypto';
import { resolve } from 'node:path';

function envInt(name: string, def: number): number {
  const v = process.env[name];
  if (!v) return def;
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : def;
}

export interface Config {
  dataDir: string;
  host: string;
  port: number;
  registryUrl: string;
  publicUrl: string | null;
  allowRegistryHttp: boolean;
  sandboxTimeoutMs: number;
  trustProxy: boolean;
  maxTarballBytes: number;
  allowFixtureReviews: boolean;
  rateLimitDisabled: boolean;
  version: string;
}

export function loadConfig(overrides: Partial<Config> = {}): Config {
  const dataDir = resolve(process.env.ASSAY_DATA_DIR || './data');
  const cfg: Config = {
    dataDir,
    host: process.env.ASSAY_HOST || '127.0.0.1',
    port: envInt('ASSAY_PORT', 4310),
    registryUrl: (process.env.ASSAY_REGISTRY_URL || 'https://registry.npmjs.org').replace(/\/+$/, ''),
    publicUrl: process.env.ASSAY_PUBLIC_URL || null,
    allowRegistryHttp: process.env.ASSAY_ALLOW_REGISTRY_HTTP === '1',
    sandboxTimeoutMs: envInt('ASSAY_SANDBOX_TIMEOUT_MS', 20000),
    trustProxy: process.env.ASSAY_TRUST_PROXY === '1',
    maxTarballBytes: envInt('ASSAY_MAX_TARBALL_BYTES', 64 * 1024 * 1024),
    allowFixtureReviews: process.env.ASSAY_ALLOW_FIXTURES !== '0',
    rateLimitDisabled: process.env.ASSAY_RATE_LIMIT_DISABLED === '1',
    version: '1.0.0',
    ...overrides,
  };
  for (const d of [cfg.dataDir, resolve(cfg.dataDir, 'runs'), resolve(cfg.dataDir, 'keys'), resolve(cfg.dataDir, 'tmp')]) {
    if (!existsSync(d)) mkdirSync(d, { recursive: true, mode: 0o700 });
  }
  return cfg;
}

export interface SigningKey {
  kid: string;
  privateKeyPem: string;
  publicKeyPem: string;
  createdAt: string;
  active: boolean;
}

export function listSigningKeys(cfg: Config): SigningKey[] {
  const keysDir = resolve(cfg.dataDir, 'keys');
  const keys: SigningKey[] = [];
  for (const file of readdirSync(keysDir)) {
    if (!file.endsWith('.pub.pem')) continue;
    const kid = file.replace('.pub.pem', '');
    const pub = readFileSync(resolve(keysDir, file), 'utf8');
    const privPath = resolve(keysDir, `${kid}.pem`);
    const priv = existsSync(privPath) ? readFileSync(privPath, 'utf8') : null;
    const metaPath = resolve(keysDir, `${kid}.meta.json`);
    let createdAt = new Date().toISOString();
    let active = false;
    if (existsSync(metaPath)) {
      try {
        const meta = JSON.parse(readFileSync(metaPath, 'utf8'));
        createdAt = meta.createdAt || createdAt;
        active = meta.active === true;
      } catch {
        /* ignore malformed meta */
      }
    }
    keys.push({ kid, privateKeyPem: priv ?? '', publicKeyPem: pub, createdAt, active });
  }
  // Sort by creation date, oldest first.
  keys.sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  return keys;
}

export function getActiveSigningKey(cfg: Config): SigningKey | null {
  const keys = listSigningKeys(cfg);
  const active = keys.find((k) => k.active);
  return active || keys[keys.length - 1] || null;
}

export function createSigningKey(cfg: Config, kid: string): SigningKey {
  const keysDir = resolve(cfg.dataDir, 'keys');
  const pair = generateKeyPairSync('ed25519');
  const priv = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const pub = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const now = new Date().toISOString();
  writeFileSync(resolve(keysDir, `${kid}.pem`), priv, { mode: 0o600 });
  writeFileSync(resolve(keysDir, `${kid}.pub.pem`), pub, { mode: 0o644 });
  writeFileSync(resolve(keysDir, `${kid}.meta.json`), JSON.stringify({ kid, createdAt: now, active: false }), { mode: 0o644 });
  return { kid, privateKeyPem: priv, publicKeyPem: pub, createdAt: now, active: false };
}

export function setActiveSigningKey(cfg: Config, kid: string): SigningKey | null {
  const keysDir = resolve(cfg.dataDir, 'keys');
  const keys = listSigningKeys(cfg);
  const target = keys.find((k) => k.kid === kid);
  if (!target) return null;
  // Deactivate all, activate target.
  for (const k of keys) {
    writeFileSync(resolve(keysDir, `${k.kid}.meta.json`), JSON.stringify({ kid: k.kid, createdAt: k.createdAt, active: k.kid === kid }), { mode: 0o644 });
  }
  return { ...target, active: true };
}

export function loadOrCreateSigningKey(cfg: Config): SigningKey {
  const keys = listSigningKeys(cfg);
  if (keys.length === 0) {
    return createSigningKey(cfg, 'key_1');
  }
  const active = keys.find((k) => k.active);
  return active || keys[0];
}
