import { createHash } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { pipeline } from 'node:stream/promises';
import { Readable } from 'node:stream';
import type { Config } from '../config.js';
import { isValidNpmName, isSemver } from '../util.js';

export interface NpmRelease {
  name: string;
  version: string;
  tarballUrl: string;
  integrity: string | null;
  shasum: string | null;
  unpackedSize: number | null;
  fileCount: number | null;
  license: string | null;
  deprecated: string | null;
  publishedAt: string | null;
  maintainers: number | null;
  repository: string | null;
  tarballPath: string;
  tarballSha256: string;
  tarballBytes: number;
}

export class RegistryError extends Error {
  constructor(message: string, public readonly code: string) {
    super(message);
    this.name = 'RegistryError';
  }
}

const MAX_METADATA_BYTES = 32 * 1024 * 1024;

function registryHost(cfg: Config): string {
  try {
    return new URL(cfg.registryUrl).hostname.toLowerCase();
  } catch {
    throw new RegistryError('ASSAY_REGISTRY_URL is not a valid URL', 'config');
  }
}

/** SSRF guard: only allow the configured registry origin or the public npm CDN. */
export function validateTarballUrl(raw: string, cfg: Config): URL {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new RegistryError(`Invalid tarball URL from registry: ${raw}`, 'bad-url');
  }
  if (u.username || u.password) throw new RegistryError('Tarball URL contains credentials', 'bad-url');
  const isHttps = u.protocol === 'https:';
  const isLocalHttp = u.protocol === 'http:' && cfg.allowRegistryHttp && (u.hostname === '127.0.0.1' || u.hostname === 'localhost');
  if (!isHttps && !isLocalHttp) throw new RegistryError(`Refusing non-HTTPS tarball URL: ${u.origin}`, 'insecure-url');
  const allowed = new Set<string>([registryHost(cfg), 'registry.npmjs.org']);
  const extra = (process.env.ASSAY_TARBALL_HOSTS || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  for (const h of extra) allowed.add(h);
  const host = u.hostname.toLowerCase();
  const ok = allowed.has(host) || host.endsWith('.npmjs.org');
  if (!ok) throw new RegistryError(`Refusing tarball host outside registry allowlist: ${host}`, 'host-not-allowed');
  if (u.port && !['443', '80'].includes(u.port)) throw new RegistryError(`Refusing non-standard port: ${u.port}`, 'bad-port');
  return u;
}

async function fetchWithCap(url: string, maxBytes: number, timeoutMs: number, headers: Record<string, string> = {}): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { headers: { 'user-agent': 'assay/1.0 (release review)', ...headers }, redirect: 'manual', signal: controller.signal });
    return res;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new RegistryError(`Registry request failed: ${msg}`, 'network');
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchNpmMetadata(name: string, cfg: Config): Promise<Record<string, unknown>> {
  if (!isValidNpmName(name)) throw new RegistryError('Invalid npm package name', 'bad-name');
  const url = `${cfg.registryUrl}/${encodeURIComponent(name)}`;
  const res = await fetchWithCap(url, MAX_METADATA_BYTES, 20000, { accept: 'application/json' });
  if (res.status === 404) throw new RegistryError(`Package not found on registry: ${name}`, 'not-found');
  if (res.status !== 200) throw new RegistryError(`Registry returned HTTP ${res.status} for ${name}`, 'registry-status');
  const len = Number(res.headers.get('content-length') || 0);
  if (len > MAX_METADATA_BYTES) throw new RegistryError('Registry metadata too large', 'too-large');
  const text = await res.text();
  if (text.length > MAX_METADATA_BYTES) throw new RegistryError('Registry metadata too large', 'too-large');
  const json = JSON.parse(text) as { versions?: Record<string, Record<string, unknown>>; time?: Record<string, string> };
  if (!json.versions || typeof json.versions !== 'object') throw new RegistryError('Registry metadata missing versions map', 'bad-metadata');
  return json as Record<string, unknown>;
}

export async function acquireNpmRelease(name: string, version: string, cfg: Config, destPath: string): Promise<NpmRelease> {
  if (!isValidNpmName(name)) throw new RegistryError('Invalid npm package name', 'bad-name');
  if (!isSemver(version)) throw new RegistryError('Invalid version (expected semver, e.g. 1.2.3)', 'bad-version');
  const meta = (await fetchNpmMetadata(name, cfg)) as {
    versions: Record<string, Record<string, unknown>>;
    time?: Record<string, string>;
  };
  const v = meta.versions[version];
  if (!v) throw new RegistryError(`Version ${version} of ${name} does not exist on the registry`, 'version-not-found');
  if (v.name && String(v.name).toLowerCase() !== name.toLowerCase()) {
    throw new RegistryError('Registry returned a manifest for a different package name', 'name-mismatch');
  }
  if (v.version && String(v.version) !== version) {
    throw new RegistryError('Registry returned a manifest for a different version', 'version-mismatch');
  }
  const dist = (v.dist || {}) as Record<string, unknown>;
  const tarballUrl = String(dist.tarball || '');
  if (!tarballUrl) throw new RegistryError('Release has no tarball URL', 'no-tarball');
  const integrity = typeof dist.integrity === 'string' ? dist.integrity : null;
  const shasum = typeof dist.shasum === 'string' ? dist.shasum : null;
  if (!integrity && !shasum) throw new RegistryError('Release has no integrity or shasum; refusing unverifiable download', 'no-integrity');

  // Download with manual redirect handling; every hop is validated against the allowlist.
  let current = validateTarballUrl(tarballUrl, cfg);
  let res: Response | null = null;
  for (let hop = 0; hop < 4; hop++) {
    res = await fetchWithCap(current.toString(), cfg.maxTarballBytes, 60000, { accept: 'application/octet-stream' });
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const loc = res.headers.get('location');
      if (!loc) throw new RegistryError('Registry redirect without Location', 'bad-redirect');
      current = validateTarballUrl(new URL(loc, current).toString(), cfg);
      continue;
    }
    break;
  }
  if (!res || res.status !== 200 || !res.body) throw new RegistryError(`Tarball download failed (HTTP ${res?.status})`, 'download-failed');
  const declared = Number(res.headers.get('content-length') || 0);
  if (declared > cfg.maxTarballBytes) throw new RegistryError('Tarball exceeds configured size limit', 'too-large');

  const hash512 = createHash('sha512');
  const hash1 = createHash('sha1');
  let bytes = 0;
  const out = createWriteStream(destPath, { mode: 0o600 });
  const nodeStream = Readable.fromWeb(res.body as Parameters<typeof Readable.fromWeb>[0]);
  nodeStream.on('data', (chunk: Buffer) => {
    bytes += chunk.length;
    if (bytes > cfg.maxTarballBytes) nodeStream.destroy(new RegistryError('Tarball stream exceeded size limit', 'too-large'));
    hash512.update(chunk);
    hash1.update(chunk);
  });
  await pipeline(nodeStream, out);

  if (integrity) {
    const [algo, expected] = integrity.split('-', 2);
    if (algo !== 'sha512' || !expected) throw new RegistryError(`Unsupported integrity algorithm: ${algo}`, 'bad-integrity');
    const actual = hash512.digest('base64');
    if (actual !== expected) throw new RegistryError('Tarball integrity mismatch (sha512) — download rejected', 'integrity-mismatch');
  } else if (shasum) {
    if (hash1.digest('hex') !== shasum) throw new RegistryError('Tarball shasum mismatch — download rejected', 'integrity-mismatch');
  }
  const sha256 = createHash('sha256').update(await (await import('node:fs/promises')).readFile(destPath)).digest('hex');

  return {
    name,
    version,
    tarballUrl: current.toString(),
    integrity,
    shasum,
    unpackedSize: typeof dist.unpackedSize === 'number' ? dist.unpackedSize : null,
    fileCount: typeof dist.fileCount === 'number' ? dist.fileCount : null,
    license: typeof v.license === 'string' ? v.license : null,
    deprecated: typeof v.deprecated === 'string' ? v.deprecated : null,
    publishedAt: meta.time?.[version] || null,
    maintainers: Array.isArray(v.maintainers) ? v.maintainers.length : null,
    repository: typeof (v.repository as { url?: string } | undefined)?.url === 'string' ? (v.repository as { url: string }).url : null,
    tarballPath: destPath,
    tarballSha256: sha256,
    tarballBytes: bytes,
  };
}
