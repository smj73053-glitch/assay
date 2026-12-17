import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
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

export function loadOrCreateSigningKey(cfg: Config): { privateKeyPem: string; publicKeyPem: string } {
  const keyPath = resolve(cfg.dataDir, 'keys', 'attestation-ed25519.pem');
  const pubPath = resolve(cfg.dataDir, 'keys', 'attestation-ed25519.pub.pem');
  if (existsSync(keyPath) && existsSync(pubPath)) {
    return { privateKeyPem: readFileSync(keyPath, 'utf8'), publicKeyPem: readFileSync(pubPath, 'utf8') };
  }
  const pair = generateKeyPairSync('ed25519');
  const priv = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const pub = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  writeFileSync(keyPath, priv, { mode: 0o600 });
  writeFileSync(pubPath, pub, { mode: 0o644 });
  return { privateKeyPem: priv, publicKeyPem: pub };
}
