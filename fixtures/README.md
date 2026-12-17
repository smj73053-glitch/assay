# Assay calibration fixtures

These 14 packages are **locally authored calibration fixtures**, not copies of
malware. Each reproduces the *behavioral shape* of a publicly documented
2025–2026 open-source supply-chain technique and is safe to run: every
"exfiltration" target is an unresolvable `.test` domain or literal loopback
sinkhole, and every credential read points at seeded canary files inside the
throwaway sandbox home.

| Fixture | Ecosystem | Expected | Technique modeled |
| --- | --- | --- | --- |
| `benign-no-hook` | npm | allow | No install-time code |
| `benign-fetch-allowlisted` | npm | allow | Postinstall network to an allowlisted registry |
| `benign-native-build` | npm | allow | Implicit `node-gyp rebuild` via `binding.gyp` |
| `delta-clean-v1` → `delta-exfil-v2` | npm | allow → block | Compromised patch release adding token exfil |
| `cred-stealer-npmrc` | npm | block | Harvest `~/.npmrc`, AWS and SSH keys → HTTP webhook |
| `cred-stealer-env-token` | npm | block | CI token env theft → HTTPS collector |
| `worm-propagate` | npm | block | Shai-Hulud style repo creation + `npm publish` |
| `obfuscated-unicode` | npm | review | base64 + `eval` and invisible Unicode (Glassworm-style) |
| `metadata-access` | npm | block | Cloud IMDS `169.254.169.254` attempt |
| `persistence-bashrc` | npm | block | `.bashrc`, `authorized_keys`, autostart writes |
| `worm-bun-loader` | npm | review | `setup_bun.js` alternate runtime (Shai-Hulud 2.0) |
| `pypi-pth-benign` | pypi | allow | `.pth` path entry only |
| `pypi-pth-stealer` | pypi | block | Executable `.pth` import line (LiteLLM-style) |

`manifest.json` is the source of truth; `npm test` and the Validation page run
every fixture end-to-end through static analysis, sealed detonation,
normalization, risk scoring and policy evaluation.
