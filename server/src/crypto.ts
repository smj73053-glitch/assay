import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  scryptSync,
  sign as edSign,
  verify as edVerify,
  timingSafeEqual,
} from 'node:crypto';
import type { SigningKey } from './config.js';

const SCRYPT_N = 1 << 14;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEYLEN = 32;

export function hashPassword(password: string): string {
  const salt = randomBytes(16);
  const hash = scryptSync(password, salt, KEYLEN, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('base64url')}$${hash.toString('base64url')}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  try {
    const [scheme, n, r, p, saltB64, hashB64] = stored.split('$');
    if (scheme !== 'scrypt') return false;
    const salt = Buffer.from(saltB64, 'base64url');
    const expected = Buffer.from(hashB64, 'base64url');
    const actual = scryptSync(password, salt, expected.length, { N: Number(n), r: Number(r), p: Number(p) });
    return actual.length === expected.length && timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

/** Password policy for a security product: 12+ chars, not a trivial/common pattern. */
export function passwordProblem(password: string): string | null {
  if (typeof password !== 'string' || password.length < 12) return 'Password must be at least 12 characters.';
  if (password.length > 200) return 'Password is too long.';
  const lower = password.toLowerCase();
  for (const bad of ['password', '123456', 'qwerty', 'letmein', 'adminadmin', 'assay']) {
    if (lower.includes(bad)) return 'Password contains a common weak pattern.';
  }
  if (/^(.)\1+$/.test(password)) return 'Password is too repetitive.';
  return null;
}

export function hashToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

function canonical(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map((v) => canonical(v)).join(',') + ']';
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonical(obj[k])).join(',') + '}';
}

export function edSignPayload(signingKey: SigningKey, payload: object): { kid: string; signature: string } {
  const key = createPrivateKey(signingKey.privateKeyPem);
  const signature = edSign(null, Buffer.from(canonical(payload)), key).toString('base64');
  return { kid: signingKey.kid, signature };
}

export function edVerifyPayload(keys: SigningKey[], payload: object, signatureB64: string): { valid: boolean; kid: string | null } {
  const canonicalPayload = Buffer.from(canonical(payload));
  const sig = Buffer.from(signatureB64, 'base64');
  for (const key of keys) {
    if (!key.publicKeyPem) continue;
    try {
      const pub = createPublicKey(key.publicKeyPem);
      if (edVerify(null, canonicalPayload, pub, sig)) {
        return { valid: true, kid: key.kid };
      }
    } catch {
      /* try next key */
    }
  }
  return { valid: false, kid: null };
}

/** Verify using a single public key (backward-compatible helper). */
export function edVerifySingle(publicKeyPem: string, payload: object, signatureB64: string): boolean {
  try {
    const pub = createPublicKey(publicKeyPem);
    return edVerify(null, Buffer.from(canonical(payload)), pub, Buffer.from(signatureB64, 'base64'));
  } catch {
    return false;
  }
}
