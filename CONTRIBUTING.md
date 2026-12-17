# Contributing to Assay

Thank you for considering contributing to Assay! Assay is a self-hosted
behavioral review laboratory for open-source package install/build/import
hooks. It detonates package releases in a sealed bubblewrap sandbox with
canary credentials and a recording DNS/HTTP/TLS sinkhole, normalizes behavior
into capabilities, diffs versions, and signs Ed25519-review attestations for
CI `allowScripts` gates.

## How to Contribute

### Reporting Issues

Use the issue templates in `.github/ISSUE_TEMPLATE/` to report bugs or request
features. When reporting a bug, please include:

* Assay version and installation method
* Operating system and architecture
* Steps to reproduce the issue
* Expected vs. actual behavior
* Relevant log output (set `ASSAY_LOG_LEVEL=debug` if applicable)

### Submitting Pull Requests

1. **Fork the repository** and create your branch from `master`.
2. **Install dependencies**: `npm install`
3. **Build the project**: `npm run build` (builds server, web, and shims)
4. **Make your changes** in a dedicated feature branch.
5. **Run the test suite**: `npm test` (55 tests must pass)
6. **Run TypeScript checks**: `npm run build:server` and `npx tsc --noEmit -p web/tsconfig.json`
7. **Commit your changes** with a clear, descriptive message.
8. **Open a pull request** against the `master` branch.

### Development Workflow

Assay is a monorepo-style project:

| Directory | Purpose |
|-----------|---------|
| `server/` | TypeScript backend (Fastify 5, node:sqlite) |
| `web/` | React 19 + Vite 6 + Tailwind 4 frontend |
| `cli/` | Command-line client (`cli/assay.mjs`) |
| `fixtures/` | 14-package calibration corpus |
| `scripts/` | Shim build script (`scripts/build-shims.mjs`) |
| `docs/` | Documentation (deploy, security, architecture, research, roadmap) |

Key npm scripts:

* `npm run build` — Build everything (server, web, shims)
* `npm run build:server` — Compile TypeScript backend
* `npm run build:web` — Build React frontend
* `npm run build:shims` — Compile C observer and copy Node/Python shims
* `npm run dev:server` — Run server in watch mode
* `npm run dev:web` — Run Vite dev server
* `npm start` — Start the server (`dist/server/index.js`)
* `npm test` — Run vitest suite
* `npm run e2e` — Run Playwright E2E tests

### Code Style

* TypeScript strict mode is enforced
* Prettier formatting (2 spaces, no semicolons where possible)
* ESLint rules configured in package.json
* Commit messages should follow conventional commits format:
  `type(scope): description`
  Example: `feat(sandbox): add TLS interception for HTTPS exfiltration`

### Testing

Assay includes a 14-package calibration corpus modeled on publicly documented
2025–2026 supply-chain attack techniques (Shai-Hulud, TeamPCP/LiteXL `.pth`,
Glassworm invisible Unicode, etc.). All fixtures are locally authored and safe
to run — they only touch seeded canary files and unresolvable `.test` domains.

Run the full test suite:

```bash
npm test          # vitest (unit, analysis, static, API, sandbox)
npm run e2e       # Playwright E2E tests
```

### Security

If you discover a security vulnerability, please do not open a public issue.
Instead, contact the maintainer directly at <INSERT_SECURITY_CONTACT>.

See `docs/security.md` for the self-security assessment and threat model.

### License

Assay is licensed under the Apache-2.0 License. By contributing, you agree
that your contributions will be licensed under the same terms.
