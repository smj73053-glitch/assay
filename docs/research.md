# Research — Assay problem justification and sources

All claims reference independent public sources; nothing is fabricated.

## 2025–2026 supply-chain incidents (install-hook attack class)

| Incident | Date | Scale | Technique | Source |
|---|---|---|---|---|
| Shai-Hulud | Sept 2025 | 500+ npm packages | `postinstall` credential theft; CISA alert | <https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem> |
| Shai-Hulud 2.0 | Nov 2025 | 796 packages, 20M weekly downloads | Bun runtime `setup_bun.js`/`bun_environment.js` loader, evades Node monitoring | <https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/> |
| LiteLLM / TeamPCP `.pth` | Mar 2026 | PyPI | Executable `.pth` import line stealing `~/.npmrc` at interpreter start | <https://securitylabs.datadoghq.com/articles/litellm-compromised-pypi-teampcp-supply-chain-campaign/> |
| Glassworm | 2026 | npm/GitHub/VS Code | Invisible Unicode / ASCII smuggling to hide payloads | <https://www.aikido.dev/blog/glassworm-returns-unicode-attack-github-npm-vscode> |
| Sonatype 2026 | 2026 | 454,600 new malicious packages, >99% npm | State of the Software Supply Chain | <https://www.sonatype.com/state-of-the-software-supply-chain/2026/open-source-malware> |
| StepSecurity / Anthropic | Jul 31 2026 | PyPI | Malicious package exfiltrating CI tokens | <https://www.stepsecurity.io/blog/anthropic-incident-ai-agent-malicious-package-pypi> |
| GitGuardian | 2026 | npm/PyPI/Docker Hub | Three supply-chain campaigns in 48 hours | <https://blog.gitguardian.com/three-supply-chain-campaigns-hit-npm-pypi-and-docker-hub-in-48-hours/> |
| Rami McCarthy / TeamPCP | 2026 | PyPI | `.pth` persistence analysis | <https://ramimac.me/teampcp/> |

## Why this problem is a major-enterprise need

- **npm v12 `allowScripts` default off** (July 2026) — creates a governance gap: enterprises need to review, diff, and sign off on which install scripts may run. Assay signs review decisions for CI `allowScripts` gates. <https://github.blog/changelog/2026-06-09-upcoming-breaking-changes-for-npm-v12/> <https://semgrep.dev/blog/2026/rip-npm-postinstall-scripts-npm-v12-default-change/>
- **SEC 8-K materiality** (2023 cybersecurity rules) — material supply-chain incidents must be disclosed; provenance of dependency installs is now a governance concern. <https://www.sec.gov/rules-regulations/2023/07/s7-09-22>
- **EU CRA reporting live** (Sept 11 2026) — cybersecurity act reporting obligations increase the need for artifact-level evidence. <https://digital-strategy.ec.europa.eu/en/policies/cra-reporting>
- **Per-seat SaaS pricing** — Socket charges $25–50 per developer seat/month; a self-hosted alternative removes per-seat cost for air-gapped/private-registry environments. <https://socket.dev/pricing>
- **Private registry / air-gap evidence gaps** — Cloud scanners cannot see artifacts in air-gapped or private-registry environments; Assay runs entirely on-prem. <https://arxiv.org/html/2603.27549v1> (npm benchmark)

## Existing solutions compared

| Solution | Model | Gaps Assay fills |
|---|---|---|
| Socket | Cloud SaaS, $25–50/dev/mo | Per-seat cost; cloud-only; no self-host/air-gap |
| GuardDog (DataDog) | Static analysis CLI | Static only; no runtime detonation or canary proof |
| OpenSSF Package Analysis | Cloud analysis pipeline | Cloud-only; research-grade |
| OSCAR | Research sandbox (arXiv:2409.09356) | Research prototype; no policy/attestation/CI integration |
| Phylum | Cloud content analysis | Cloud-only; no sealed detonation |
| **Assay** | Self-hosted, free | Runtime detonation + canary proof + Ed25519 attestations + CI gate + air-gap friendly |

## Sources used for fixture design

- Shai-Hulud / CanisterSprawl propagation → `worm-propagate` (repo creation + publish)
- Shai-Hulud 2.0 `setup_bun.js` → `worm-bun-loader` (alternate runtime)
- TeamPCP/LiteLLM `.pth` → `pypi-pth-stealer` (executable `.pth`) and `pypi-pth-benign`
- Glassworm invisible Unicode → `obfuscated-unicode`
- CI token theft waves → `cred-stealer-env-token`
- Credential file harvesting → `cred-stealer-npmrc`
- IMDS 169.254.169.254 → `metadata-access`
- `.bashrc`/SSH/autostart persistence → `persistence-bashrc`
- Compromised patch release → `delta-clean-v1` → `delta-exfil-v2`
