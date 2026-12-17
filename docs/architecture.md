# Architecture — Assay

Assay is a single-process TypeScript backend (Fastify 5) with a React 19 frontend, backed by `node:sqlite`, plus a bubblewrap sandbox with in-sandbox DNS/HTTP/TLS observation.

## Directory layout

```
assay/
  server/src/             backend TypeScript
    index.ts              process entry, createContext, graceful shutdown
    app.ts                Fastify app, security headers, host/CSRF guards
    config.ts             env-driven config
    context.ts            capability probing
    db.ts                 Store (SQLite), DEFAULT_POLICY
    auth.ts               sessions, login limiter, CSRF, bearer tokens, guard
    crypto.ts             scrypt, Ed25519, canonical JSON
    registry/npm.ts       tarball fetch + integrity verify
    analyzer/
      pipeline.ts         ReviewQueue, runReview, attestation signing, redaction
      static.ts           static analysis (hooks, pth, obfuscation, credentials)
      tar.ts              safe extraction
      sandbox.ts          bwrap runner, canaries, CA env, home/pkg diff
      normalize.ts        events → capabilities + indicators
      risk.ts             risk score + verdict
      policy.ts           policy evaluation
      diff.ts             differential capability diff
      ca.ts               ephemeral sandbox CA generation
      validation.ts       14-fixture calibration corpus
      fixtures.ts         manifest loader
      shims/              node-shim.cjs, sitecustomize.py, assay_shim.c, observer.py
    routes/{auth,reviews,governance}.ts
    types.ts              shared TS types
    util.ts               ids, hashing, validation
  cli/assay.mjs           command-line client
  web/                    React + Vite + Tailwind frontend
  fixtures/               14 calibration packages + manifest.json
  scripts/build-shims.mjs builds shims + compiles C observer
  docs/                   documentation
```

## Data flow (one review)

```
registry/fixture fetch → integrity verify → safe tar extract → static scan
                                                          ↓
                                                    sandbox detonation (bwrap)
                                                          ↓
                                                    observer + shims record events
                                                          ↓
                                                    normalize → capabilities/indicators
                                                          ↓
                                                    risk score + verdict
                                                          ↓
                                                    policy evaluation
                                                          ↓
                                                    differential diff (if compare)
                                                          ↓
                                                    Ed25519 review attestation
```

## Pipeline stages (SSE-streamed)

`fetch → verify → extract → static → sandbox → normalize → diff → policy → attest → completed`

## Key design decisions (ADRs)

### ADR-1: Problem domain — behavioral review of install hooks
Chosen over Sluice's domain (MCP/agent tool-call firewall). Install/build/import hooks are the highest-volume 2026 attack class with a zero-CVE patch path; governance around them (npm v12 `allowScripts`) is unsolved for enterprises.

### ADR-2: Ephemeral per-install sandbox CA for TLS interception
A per-install CA is generated at `${dataDir}/keys/sandbox-ca.pem|key`. The observer peeks TLS ClientHello for SNI, mints per-SNI leaf certs, completes the handshake, and records decrypted HTTP requests + canary labels. CA is trusted inside the sandbox only via env vars. Enables proven canary exfil over HTTPS. Limitation: does not defeat certificate pinning.

### ADR-3: Independently random canaries
13 canary values (NPM_TOKEN, GITHUB_TOKEN, AWS_*, OPENAI_API_KEY, etc.) are independently random so no value is a substring of another, preventing misattribution of leaks. Redacted in all stored artifacts.

### ADR-4: Verdict thresholds
`allow < 25`, `review 25–69`, `block ≥ 70`. Canary exfiltration, propagation, and metadata+secret force block regardless of score.

### ADR-5: Effective verdict = human decision or machine verdict
Human `allow`/`block` decisions create signed decision attestations and override `effectiveVerdict`. Machine `verdict` is unchanged; both are exposed in the detail endpoint.

### ADR-6: Host-bound by default
Binds to `127.0.0.1` unless `ASSAY_PUBLIC_URL` is set. Session cookie is Secure only over HTTPS public URL. Host-header allowlist prevents DNS-rebinding.

### ADR-7: SQLite single-node
`node:sqlite` (`DatabaseSync`) in WAL mode. Simple, zero extra dependency, file-backed. No HA/clustering.

### ADR-8: Calibration fixture corpus
14 locally authored, safe packages modeled on public 2025–2026 TTPs. All exfiltration targets are unresolvable `.test` domains; credentials read are seeded canaries. Not live malware.

### ADR-9: Free, no paid tier
No billing, seat limits, or payments. Apache-2.0, self-hosted. Payment integration deferred until/unless a hosted tier is desired.

## Limitations

- Single-node SQLite; no multi-instance HA
- TLS interception via ephemeral CA (no certificate pinning bypass)
- npm not on sandbox PATH (publish attempts recorded, not executed)
- PyPI limited to `.pth`/setup.py import-line detonation
- Fixture corpus synthetic; not live malware
- Requires bubblewrap + unprivileged user namespaces for detonation
