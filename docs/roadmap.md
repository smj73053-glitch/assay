# Roadmap — Assay

## v1.0 (current) — shipped

- Self-hosted backend (Fastify 5 + TypeScript + node:sqlite)
- React 19 + Tailwind 4 "lab report" frontend (dark/light themes)
- Auth: first-run admin, scrypt, HttpOnly SameSite=Strict session, CSRF, bearer tokens, RBAC (admin/reviewer)
- Registry fetch with HTTPS-only, integrity verify, host allowlist
- Safe tar extraction (traversal/absolute/symlink/special/size/entry limits)
- Static analysis: lifecycle hooks, implicit node-gyp, executable `.pth`, base64+eval, invisible Unicode/PUA, credential references
- Sealed sandbox detonation (bubblewrap) + observer DNS/HTTP/TLS sinkhole + ephemeral per-install CA for HTTPS interception
- Canary credentials (13 independently random), redacted in artifacts
- Normalize → capabilities/indicators → risk score → verdict (allow <25, review 25–69, block ≥70)
- Policy engine with block/review rules; allowlist; score thresholds
- Differential review vs prior release (new capabilities/domains/secret reads)
- Ed25519-signed review + decision attestations; `/api/verify`; portable attestation documents
- Human decisions (allow/block + reason) with signed decision attestations
- Export bundles (review + artifacts + attestations + public key)
- SSE review progress; audit log; policy editor; token management
- CLI (`cli/assay.mjs`): review, verify, gate
- 14-package calibration corpus; 14/14 validation, 0 FP / 0 FN
- vitest unit/analysis/static tests; Playwright E2E + screenshots
- docs: deploy, security, architecture, research, roadmap

## v1.1 (near term)

- PyPI registry support (PyPI JSON API + wheel/tarball fetch)
- `setup.py` / build-backend import-line detonation beyond `.pth`
- Scheduled validation runs (cron-like) with email/webhook alert on regression
- Comparison dashboard: baseline vs current release diff visualization
- CI/CD GitHub Action wrapping `assay gate`
- More fixture TTPs (typosquatting, dependency confusion, long-lived sessions)

## v1.2 (medium term)

- Multi-tenant workspaces / teams
- LDAP/OIDC login (in addition to local accounts)
- Offline/air-gapped mode with pre-vetted allowlist import/export
- SBOM ingestion and correlation with review results
- Plugin shim registry (language-specific observers beyond Node/Python)

## v1.3 (long term)

- Hosted Assay option (opt-in, per-seat) — only if demand justifies; self-hosted free tier remains
- ML-assisted triage of review queue (optional, opt-in, model runs locally)
- Integration with private registries (Artifactory, Nexus, Verdaccio) via webhook
- SIEM export (CEF/JSON) of attestations and decisions

## Out of scope (deliberately)

- Not a vulnerability scanner (no CVE matching)
- Not an MCP/agent tool-call firewall (that is Sluice's domain)
- Not a general SBOM or license compliance tool
- Not a malware sandbox for arbitrary executables (install-hook scoped)
