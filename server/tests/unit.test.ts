import { describe, expect, it } from 'vitest';
import { createPrivateKey, generateKeyPairSync } from 'node:crypto';
import { edSignPayload, edVerifyPayload, hashPassword, hashToken, passwordProblem, verifyPassword } from '../src/crypto.js';
import { canonicalJson, isSemver, isValidNpmName, safeEqual, sha256Hex } from '../src/util.js';
import type { SigningKey } from '../src/config.js';

describe('password hashing', () => {
  it('round-trips scrypt hashes with a unique salt', () => {
    const a = hashPassword('correct horse battery staple 42');
    const b = hashPassword('correct horse battery staple 42');
    expect(a).not.toEqual(b);
    expect(a.startsWith('scrypt$16384$8$1$')).toBe(true);
    expect(verifyPassword('correct horse battery staple 42', a)).toBe(true);
    expect(verifyPassword('wrong password 12345', a)).toBe(false);
  });

  it('rejects malformed stored hashes without throwing', () => {
    expect(verifyPassword('anything', 'not-a-hash')).toBe(false);
    expect(verifyPassword('anything', 'scrypt$1$1$1$bad$bad')).toBe(false);
  });

  it('enforces the password policy', () => {
    expect(passwordProblem('short')).toMatch(/12 characters/);
    expect(passwordProblem('myPasswordSecure!')).toMatch(/common weak pattern/);
    expect(passwordProblem('aaaaaaaaaaaaaaaa')).toMatch(/repetitive/);
    expect(passwordProblem('V7q!mZ2#pL9@xD4$')).toBeNull();
  });

  it('hashes API tokens deterministically without storing raw tokens', () => {
    expect(hashToken('assay_abc')).toBe(hashToken('assay_abc'));
    expect(hashToken('assay_abc')).toHaveLength(64);
    expect(hashToken('assay_abc')).not.toBe(hashToken('assay_abd'));
  });
});

describe('ed25519 attestation signing', () => {
  it('signs canonical payloads and detects tampering', () => {
    const pair = generateKeyPairSync('ed25519');
    const priv = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const pub = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const signingKey: SigningKey = { kid: 'key_test', privateKeyPem: priv, publicKeyPem: pub, createdAt: new Date().toISOString(), active: true };
    const payload = { type: 'https://assay.local/attestation/review/v1', verdict: 'block', riskScore: 97, nested: { b: 2, a: [1, 2, 3] } };
    const { signature } = edSignPayload(signingKey, payload);
    const verified = edVerifyPayload([signingKey], payload, signature);
    expect(verified.valid).toBe(true);
    expect(verified.kid).toBe('key_test');
    expect(edVerifyPayload([signingKey], { ...payload, verdict: 'allow' }, signature).valid).toBe(false);
    expect(edVerifyPayload([signingKey], payload, signature.slice(0, -4) + 'AAAA').valid).toBe(false);
    // Key ordering does not affect the signature because payloads are canonicalized by sorted keys.
    expect(edVerifyPayload([signingKey], { nested: { a: [1, 2, 3], b: 2 }, riskScore: 97, verdict: 'block', type: payload.type }, signature).valid).toBe(true);
    expect(() => createPrivateKey(priv)).not.toThrow();
  });

  it('canonicalJson orders object keys deterministically and drops undefined', () => {
    expect(canonicalJson({ b: 1, a: undefined, c: { z: 1, y: [{ d: 1, c: 2 }] } })).toBe('{"b":1,"c":{"y":[{"c":2,"d":1}],"z":1}}');
    expect(sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });
});

describe('input validators', () => {
  it('accepts valid npm package names and rejects malicious forms', () => {
    for (const ok of ['lodash', 'litellm', '@scope/pkg', 'a.b-c_d', '@tanstack/react-query']) expect(isValidNpmName(ok), ok).toBe(true);
    for (const bad of ['', '../etc/passwd', '@scope/../evil', 'pkg/evil', 'https://evil.test/pkg', '.hidden', 'pkg name', '@scope/', 'a'.repeat(215), 'UPPER']) {
      expect(isValidNpmName(bad), bad).toBe(false);
    }
  });

  it('accepts strict semver versions only', () => {
    for (const ok of ['1.0.0', '0.0.1', '1.2.3-beta.1', '1.2.3+build.5']) expect(isSemver(ok), ok).toBe(true);
    for (const bad of ['', 'latest', '^1.2.3', '1.2', 'v1.2.3', '1.2.3; rm -rf /', '1.2.3\n4.5.6', '9999.0.0-'.repeat(10)]) expect(isSemver(bad), bad).toBe(false);
  });

  it('compares tokens in constant time safely', () => {
    expect(safeEqual('abc', 'abc')).toBe(true);
    expect(safeEqual('abc', 'abd')).toBe(false);
    expect(safeEqual('abc', 'abcd')).toBe(false);
  });
});
