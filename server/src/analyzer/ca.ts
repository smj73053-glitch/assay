import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export interface SandboxCa {
  certPath: string;
  keyPath: string;
  available: boolean;
}

/**
 * Creates an ephemeral local CA used only inside detonation sandboxes. The
 * sinkhole signs per-host leaf certificates on the fly so HTTPS requests are
 * decrypted and recorded. The sandbox only trusts this CA through explicit
 * environment variables; the host trust store is never modified.
 */
export function ensureSandboxCa(cfg: { dataDir: string }): SandboxCa {
  const dir = join(cfg.dataDir, 'keys');
  const certPath = join(dir, 'sandbox-ca.pem');
  const keyPath = join(dir, 'sandbox-ca.key');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (existsSync(certPath) && existsSync(keyPath)) {
    return { certPath, keyPath, available: true };
  }
  const probe = spawnSync('openssl', ['version'], { encoding: 'utf8', timeout: 3000 });
  if (probe.status !== 0 || probe.error) return { certPath, keyPath, available: false };
  const res = spawnSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '365',
      '-subj',
      '/CN=Assay Sandbox Observation CA/O=Assay Local Sandbox',
      '-addext',
      'basicConstraints=critical,CA:TRUE',
      '-addext',
      'keyUsage=critical,keyCertSign,cRLSign',
    ],
    { encoding: 'utf8', timeout: 15000 }
  );
  if (res.status !== 0 || !existsSync(certPath) || !existsSync(keyPath)) {
    console.warn('[assay] could not create sandbox CA; HTTPS interception disabled:', (res.stderr || '').trim().split('\n')[0]);
    return { certPath, keyPath, available: false };
  }
  chmodSync(keyPath, 0o600);
  // Sanity check: both files must be readable PEM.
  try {
    if (!readFileSync(certPath, 'utf8').includes('BEGIN CERTIFICATE') || !readFileSync(keyPath, 'utf8').includes('PRIVATE KEY')) {
      return { certPath, keyPath, available: false };
    }
  } catch {
    return { certPath, keyPath, available: false };
  }
  return { certPath, keyPath, available: true };
}

/** Writes per-sandbox config used by observer.py (never mutates the host trust store). */
export function sandboxCaConfig(ca: SandboxCa, boxDir: string): string {
  const p = join(boxDir, 'ca-config.json');
  writeFileSync(p, JSON.stringify({ caCert: '/etc/assay/ca.pem', caKey: '/etc/assay/ca.key', available: ca.available }), { mode: 0o644 });
  return p;
}
