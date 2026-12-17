# Assay — Release Review Laboratory

**Assay** is a self-hosted behavioral review lab for open-source package install/build/import hooks. It detonates a package release's lifecycle scripts in a sealed bubblewrap sandbox with canary credentials and a recording DNS/HTTP/TLS sinkhole, normalizes behavior into capabilities, diffs versions, and signs Ed25519-review attestations for CI `allowScripts` gates.

![Assay overview (light mode)](docs/screenshots/overview-light.svg)

## Why Assay exists

2025–2026 saw the highest-volume supply-chain attack class on record: malicious install/build hooks (npm `postinstall`, PyPI `.pth`/`setup.py`) with a **zero-CVE patch path** — the package itself is never flagged, only its behavior at install time.

Notable incidents:
- **Shai-Hulud** (Sept 2025): 500+ npm packages, CISA alert — credential theft via install hooks. <https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem>
- **Shai-Hulud 2.0** (Nov 2025): 796 packages, 20M weekly downloads, Bun-runtime `setup_bun.js` loader evading Node-level monitoring. <https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/>
- **LiteLLM/TeamPCP `.pth`** (Mar 2026): PyPI `.pth` import-line persistence stealing `~/.npmrc`. <https://securitylabs.datadoghq.com/articles/litellm-compromised-pypi-teampcp-supply-chain-campaign/>
- **Glassworm** (2026): invisible Unicode / ASCII smuggling to hide payloads. <https://www.aikido.dev/blog/glassworm-returns-unicode-attack-github-npm-vscode>
- **Sonatype 2026**: 454,600 new malicious packages, >99% on npm. <https://www.sonatype.com/state-of-the-software-supply-chain/2026/open-source-malware>
- **StepSecurity/Anthropic incident** (Jul 31 2026): malicious PyPI package exfiltrating CI tokens. <https://www.stepsecurity.io/blog/anthropic-incident-ai-agent-malicious-package-pypi>

Existing tooling (Socket, GuardDog, OpenSSF Package Analysis, OSCAR, Phylum) is either cloud-only, per-seat SaaS ($25–50/dev/mo at Socket), static-analysis-only, or research-grade. npm v12 turns `allowScripts` off by default (July 2026) but leaves a **governance gap**: how do enterprises review, diff, and sign off on which scripts may run? Assay fills that gap, self-hosted and air-gap friendly.

## What Assay does

1. **Fetch & verify** — downloads a registry tarball over HTTPS only, validates sha512/sha1 integrity, and host-allowlists redirects.
2. **Safe extraction** — rejects traversal, absolute paths, symlinks, device nodes, oversized archives before anything touches disk.
3. **Static analysis** — finds lifecycle hooks, implicit `binding.gyp`/node-gyp builds, executable `.pth` lines, base64+`eval`, invisible Unicode/PUA/zero-width chars, credential references.
4. **Sealed detonation** — runs the hook in bubblewrap (`--unshare-all`) with a fake home seeded with independently random canary credentials; outbound DNS/HTTP/TLS is intercepted by an in-sandbox recording sinkhole (ephemeral per-SNI CA for HTTPS interception). Canary values are redacted in stored artifacts.
5. **Normalize → risk → policy** — maps events to capabilities, scores risk (allow <25, review 25–69, block ≥70), forces block on canary exfiltration/propagation/metadata+secret, evaluates policy rules.
6. **Differential review** — diffs capabilities, domains, secret reads vs a prior reviewed release (e.g. a compromised patch).
7. **Sign & decide** — Ed25519-signed review attestation; human decisions create signed decision attestations; public `/api/verify` endpoint and portable attestation documents for offline verification.

## Stack

- Node 22 + TypeScript backend: Fastify 5, built-in `node:sqlite`, zod, tar, vitest, @playwright/test
- React 19 + Vite 6 + Tailwind 4 frontend, lucide-react, IBM Plex Sans/Mono + Instrument Serif
- Sandbox: bubblewrap, observer.py TLS sinkhole, Node shim (`--require`), Python shim (`sitecustomize.py`)
- Open-source, Apache-2.0, self-hosted, bind to loopback by default

## Quick start

```bash
# install deps (done once)
npm install

# build server + shims + web
npm run build

# start the server (binds 127.0.0.1:4310 by default)
npm start

# open http://127.0.0.1:4310 and create the administrator account
```

### Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `ASSAY_DATA_DIR` | `./data` | Data directory (DB, keys, runs) |
| `ASSAY_HOST` | `127.0.0.1` | Bind host |
| `ASSAY_PORT` | `4310` | Bind port |
| `ASSAY_PUBLIC_URL` | (none) | Public URL (enables Secure cookie + host allowlist entry) |
| `ASSAY_ALLOWED_HOSTS` | (none) | Extra comma-separated hostnames allowed in the Host header |
| `ASSAY_REGISTRY_URL` | `https://registry.npmjs.org` | Upstream registry (HTTPS only) |
| `ASSAY_SANDBOX_TIMEOUT_MS` | `20000` | Sandbox detonation timeout |
| `ASSAY_MAX_TARBALL_BYTES` | `67108864` | Max tarball size (64 MB) |
| `ASSAY_ALLOW_FIXTURES` | `1` | Allow local calibration fixture reviews |
| `ASSAY_RATE_LIMIT_DISABLED` | (none) | Set `1` to disable API rate limiting |
| `ASSAY_MAX_CONCURRENT` | `2` | Max concurrent sandbox detonations |
| `ASSAY_KEEP_RUNS` | (none) | Keep sandbox run directories for inspection |
| `ASSAY_TARBALL_HOSTS` | (none) | Comma-separated additional tarball fetch hosts |
| `ASSAY_TRUST_PROXY` | (none) | Set `1` if behind a reverse proxy |

## Testing

```bash
# unit + analysis + static tests (fast)
npx vitest run server/tests/unit.test.ts server/tests/analysis.test.ts server/tests/static.test.ts

# full suite including sealed sandbox detonation (requires bubblewrap)
npm test          # vitest run
npm run e2e       # Playwright E2E + screenshots
```

The 14-package calibration corpus runs end-to-end through static analysis, sandbox detonation, normalization, risk scoring, and policy. Expected: **14/14 pass, 9/9 malicious detected, 5/5 benign allowed, 0 false positives, 0 false negatives.**

## CLI

```bash
ASSAY_TOKEN=<token from UI> npm run cli -- review lodash@4.17.21 --wait
ASSAY_TOKEN=<token> npm run cli -- review --fixture cred-stealer-npmrc --wait --json
ASSAY_TOKEN=<token> npm run cli -- verify <attestation-id>
ASSAY_TOKEN=<token> npm run cli -- gate <review-id>
```

## Documentation

- `docs/deploy.md` — installation, systemd unit, production deployment
- `docs/security.md` — self-security assessment, threat model, limitations
- `docs/architecture.md` — architecture + architectural decision records
- `docs/research.md` — research, sources, and problem justification
- `docs/roadmap.md` — roadmap
- `web/` — React frontend source
- `server/` — TypeScript backend
- `cli/assay.mjs` — command-line client
- `fixtures/` — 14 locally authored calibration fixtures (safe, `.test` sinkhole targets only)

## Screenshots

Overview (light):<br>
![Assay overview — light mode](docs/screenshots/overview-light.svg)

Overview (dark):<br>
![Assay overview — dark mode](docs/screenshots/overview-dark.svg)

Triage queue:<br>
![Assay triage queue](docs/screenshots/triage.svg)

New review:<br>
![Assay new review](docs/screenshots/new-review.svg)

Review detail:<br>
![Assay review detail](docs/screenshots/review-detail.svg)

Policy editor:<br>
![Assay policy editor](docs/screenshots/policy.svg)

Validation corpus:<br>
![Assay validation corpus](docs/screenshots/validation.svg)

Attestations:<br>
![Assay attestations](docs/screenshots/attestations.svg)

Mobile view:<br>
![Assay mobile](docs/screenshots/mobile.svg)


## Security & licensing

Free and open source (Apache-2.0). No paid tier, no seat limits, no payments. Self-hosted; bind to loopback unless `ASSAY_PUBLIC_URL` is set. See `docs/security.md` for the self-security assessment and known limitations.
