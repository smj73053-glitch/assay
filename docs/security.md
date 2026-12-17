# Security — Assay self-security assessment

Assay is a security product, so it is held to a higher bar. This document is our honest self-assessment: design, threat model, what we do NOT protect against, and known limitations.

## Design security properties

| Property | Implementation |
|---|---|
| Authentication | First-run admin setup; scrypt password hashing (N=16384, r=8, p=1, 32-byte key, random 16-byte salt); opaque HttpOnly `SameSite=Strict` session cookie (12h TTL) |
| Authorization | Roles `admin` / `reviewer`; `admin`-only routes (policy, tokens, users, audit, validation run); reviewers cannot mutate policy or read audit |
| CSRF | `x-assay-csrf` header token bound to the session; Origin must match Host; `null` Origin rejected; mutations require `Content-Type: application/json` |
| Host guard | Host header allowlist (`localhost`, `127.0.0.1`, `[::1]`, configured host, `ASSAY_PUBLIC_URL` hostname, `ASSAY_ALLOWED_HOSTS`); 421 otherwise |
| API tokens | `assay_<base64url>` bearer tokens, SHA-256 hashed at rest, never displayed twice; per-user scoping; revocable |
| Security headers | CSP (`default-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `COOP/CORP same-origin`, `Cache-Control: no-store` on API, HSTS when public URL is HTTPS |
| Rate limiting | Login (8 failures / 10 min), global API bucket, review creation bucket, validation-run bucket (4 / 2 min), 409 if validation already running |
| Input validation | zod schemas on every body; npm name + semver validation; review IDs restricted to `rev_<20 hex>`; attestation IDs to `att_<20 hex>` |
| Secrets at rest | Password hashes and API token hashes only; raw tokens shown once at creation; signing key persisted (600) |
| Sandbox isolation | bubblewrap `--unshare-all --die-with-parent --new-session`; read-only system binds; writable only fake home, `/pkg`, `/var/log/assay`; loopback-only resolv/hosts; no proxy env vars; timeout via `timeout -k 3 -s KILL` |
| Canary credentials | 13 independently random values (no value is a substring of another) seeded into env + home files; redacted in stored artifacts via `<CANARY:LABEL>` placeholders |
| Attestations | Ed25519 (RFC 8032), sorted-key canonical JSON, review + decision statement types, public `/api/verify`, portable attestation documents with embedded public key |
| Archive safety | tar traversal/absolute/symlink/special-type/size/entry-count rejection before any write; post-extraction link sweep |

## Threat model

**In scope (defended):**
- Malicious package install/build hooks exfiltrating credentials via DNS/HTTP/HTTPS — detected via shims + observer + canary proof
- Silent compromised patch releases — detected via differential capability diff vs baseline
- Credential harvesting at install time (`.npmrc`, AWS, SSH, env tokens) — detected via env/fs shim reads + canary exfil
- Alternate-runtime evasion (Bun `setup_bun.js`) — detected and escalated to review
- Cloud metadata service (IMDS) access attempts — blocked by policy
- Persistence via shell profiles / SSH keys / autostart — detected via home-directory diff
- Cross-origin API abuse — Origin/Host/CSRF guards
- Replay / tampering of review decisions — Ed25519 signatures verified on read

**Out of scope (not defended):**
- Compromise of the host running Assay — the sandbox escapes only as far as the host kernel allows; run Assay on a dedicated host/VM
- Malicious code that never executes at install time (lazy imports, runtime-only payloads) — Assay reviews install-time behavior
- Supply-chain attacks upstream of the registry (compromised maintainer accounts, typosquatting) — out of scope
- Denial of service — rate limits mitigate but do not eliminate
- Attacks on the administrator's browser session beyond CSRF/XSS headers

## Known limitations

1. **TLS MITM via ephemeral CA** — The sandbox generates a per-install CA and mints leaf certs per SNI, trusted only inside the sandbox via `NODE_EXTRA_CA_CERTS` etc. This works for standard TLS stacks but does not intercept certificate-pinned clients or custom trust stores.
2. **npm action proxy unsupported** — `npm` is not on the sandbox PATH; `npm publish` attempts are recorded as spawn attempts but cannot actually publish.
3. **PyPI scope limited to `.pth`/setup.py import detonation** — Wheel builds and arbitrary `setup.py` execution beyond `.pth` lines are not fully modeled.
4. **Fixture corpus is synthetic** — The 14 calibration fixtures are locally authored, safe reproductions of documented TTPs; they are not live malware.
5. **bubblewrap dependency** — Without `bwrap`, detonation-backed reviews fail; install bubblewrap and enable unprivileged user namespaces.
6. **scrypt memory limit** — N=16384 (~16MB) chosen to work under container memory limits; tune `SCRYPT_N` upward for higher security if memory permits.
7. **Single-instance** — SQLite file database; no multi-node clustering or HA.

## Security headers check

Run against a live instance:

```bash
curl -sI http://127.0.0.1:4310/api/health
```

Expected: `x-content-type-options: nosniff`, `x-frame-options: DENY`, `content-security-policy` with `frame-ancestors 'none'`, `cache-control: no-store`.

## Responsible disclosure

Assay is a self-hosted internal tool. If you find a security issue, contact the repository maintainer directly; there is no bug bounty program.
