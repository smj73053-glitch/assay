# Deployment — Assay

Assay is a single Node 22 process that binds to `127.0.0.1` by default. It stores its SQLite database, signing keys, and sandbox run directories under `ASSAY_DATA_DIR` (default `./data`).

## Supported platforms

| Platform | Sandbox detonation | Notes |
|---|---|---|
| Linux (bubblewrap + unprivileged user namespaces) | ✅ Full | Primary platform |
| macOS | ⚠️ Static only | `bwrap` is not available; install-time hooks cannot be detonated. Static analysis + policy still work. |
| Windows | ⚠️ WSL2 only | Run Assay inside WSL2 (Linux subsystem). Native Windows is not supported because `bubblewrap` and `node:sqlite` require Linux. |

---

## Linux — install by distribution

Assay needs: **Node.js ≥ 22.5**, **bubblewrap (`bwrap`)**, **Python 3**, **gcc**, **make**, **openssl**, **curl**, **tar**, and **unprivileged user namespaces** enabled.

### Ubuntu / Debian

```bash
# 1. Install system dependencies
sudo apt-get update
sudo apt-get install -y nodejs npm python3 gcc make openssl curl tar bubblewrap

# 2. Ensure Node is >= 22 (Ubuntu/Debian repos may ship older Node; use NodeSource if needed)
node --version   # must be >= 22.5
# If too old:
# curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
# sudo apt-get install -y nodejs

# 3. Enable unprivileged user namespaces (required by bubblewrap)
sysctl kernel.unprivileged_userns_clone   # should be 1
# If not:
# sudo sysctl -w kernel.unprivileged_userns_clone=1

# 4. Clone and build
git clone <your-repo> assay
cd assay
npm install
npm run build

# 5. Run
ASSAY_DATA_DIR=/var/lib/assay npm start
```

### RHEL / CentOS / AlmaLinux / Rocky Linux

```bash
# 1. Install system dependencies
sudo dnf install -y nodejs npm python3 gcc make openssl curl tar bubblewrap
# On older RHEL/CentOS 7/8 stream without dnf, use yum instead.

# 2. Verify Node >= 22
node --version

# 3. Enable unprivileged user namespaces
sudo sysctl -w kernel.unprivileged_userns_clone=1
# To make persistent: echo "kernel.unprivileged_userns_clone=1" >> /etc/sysctl.conf

# 4. Clone and build
git clone <your-repo> assay
cd assay
npm install
npm run build

# 5. Run
ASSAY_DATA_DIR=/var/lib/assay npm start
```

### Fedora

```bash
# 1. Install system dependencies
sudo dnf install -y nodejs npm python3 gcc make openssl curl tar bubblewrap

# 2. Verify Node >= 22
node --version

# 3. Enable unprivileged user namespaces
sudo sysctl -w kernel.unprivileged_userns_clone=1

# 4. Clone and build
git clone <your-repo> assay
cd assay
npm install
npm run build

# 5. Run
ASSAY_DATA_DIR=/var/lib/assay npm start
```

### Arch Linux

```bash
# 1. Install system dependencies
sudo pacman -Syu --needed nodejs npm python gcc make openssl curl tar bubblewrap

# 2. Verify Node >= 22
node --version

# 3. Enable unprivileged user namespaces (usually enabled by default on Arch)
sudo sysctl -w kernel.unprivileged_userns_clone=1

# 4. Clone and build
git clone <your-repo> assay
cd assay
npm install
npm run build

# 5. Run
ASSAY_DATA_DIR=/var/lib/assay npm start
```

### Alpine Linux

```bash
# 1. Install system dependencies
sudo apk add --no-cache nodejs npm python3 gcc make openssl curl tar bubblewrap

# 2. Verify Node >= 22
node --version

# 3. Enable unprivileged user namespaces
sudo sysctl -w kernel.unprivileged_userns_clone=1

# 4. Clone and build
git clone <your-repo> assay
cd assay
npm install
npm run build

# 5. Run
ASSAY_DATA_DIR=/var/lib/assay npm start
```

### Generic Linux (any distro)

If your distro is not listed above, install the equivalent packages for: `nodejs (≥22.5)`, `npm`, `python3`, `gcc`, `make`, `openssl`, `curl`, `tar`, `bubblewrap`, then run:

```bash
git clone <your-repo> assay
cd assay
npm install
npm run build
ASSAY_DATA_DIR=/var/lib/assay npm start
```

---

## macOS

Assay runs on macOS **without sandbox detonation** because `bubblewrap` (`bwrap`) is not available on macOS. Static analysis, policy evaluation, attestation signing, and the UI all work; install-time hook detonation is skipped.

### Install via Homebrew

```bash
# 1. Install Homebrew (if not installed)
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

# 2. Install dependencies
brew install node@22 python gcc make openssl curl

# 3. Add Node to PATH (Homebrew Apple Silicon)
echo 'export PATH=/opt/homebrew/opt/node@22/bin:$PATH' >> ~/.zshrc
source ~/.zshrc

# 4. Verify
node --version   # >= 22.5

# 5. Clone and build
git clone <your-repo> assay
cd assay
npm install
npm run build

# 6. Run (static-only mode; sandbox-backed reviews will fail without bwrap)
ASSAY_DATA_DIR=~/Library/Application\ Support/assay npm start
```

**Limitation on macOS:** Reviews that require sandbox detonation will fail with "bubblewrap not found". Packages without install hooks (`benign-no-hook` style) still review successfully via static analysis.

---

## Windows

Assay is **not supported natively on Windows**. It must run inside **WSL2** (Windows Subsystem for Linux), which provides a Linux kernel where `bubblewrap` and `node:sqlite` work.

### Install via WSL2 (Ubuntu recommended)

```powershell
# 1. Install WSL2 (PowerShell, Administrator)
wsl --install -d Ubuntu
# Restart your computer when prompted.

# 2. Open the Ubuntu terminal from WSL, then:
sudo apt-get update
sudo apt-get install -y nodejs npm python3 gcc make openssl curl tar bubblewrap

# 3. Use NodeSource if Ubuntu's Node is < 22
node --version

# 4. Clone and build inside WSL
git clone <your-repo> assay
cd assay
npm install
npm run build

# 5. Run inside WSL
ASSAY_DATA_DIR=/var/lib/assay npm start
```

Then access the UI at `http://127.0.0.1:4310` from Windows (WSL2 forwards localhost to Windows).

**Native Windows (without WSL2):** Not supported. `bubblewrap` requires Linux namespaces and does not run on Windows.

---

## Common: build, run, and systemd

After installing dependencies for your OS:

```bash
npm install        # installs server + web + shim dependencies
npm run build      # build:server + build:web + build:shims
```

Artifacts:
- `dist/server/` — compiled backend
- `dist/web/` — bundled frontend (served by Fastify)
- `dist/shims/` — `libassay.so`, `node-shim.cjs`, `sitecustomize.py`, `observer.py`

### Run

```bash
npm start
# or directly:
node --no-warnings dist/server/index.js
```

The server prints its data dir, registry, and sandbox capabilities on startup. On first run there is no administrator account — open the UI (`http://127.0.0.1:4310`) and create one via the setup form.

### systemd unit (Linux only)

Create `/etc/systemd/system/assay.service`:

```ini
[Unit]
Description=Assay Release Review Laboratory
After=network.target

[Service]
Type=simple
User=assay
WorkingDirectory=/opt/assay
Environment="ASSAY_DATA_DIR=/var/lib/assay"
Environment="ASSAY_HOST=127.0.0.1"
Environment="ASSAY_PORT=4310"
Environment="ASSAY_PUBLIC_URL=https://assay.example.com"
Environment="ASSAY_SANDBOX_TIMEOUT_MS=20000"
Environment="ASSAY_MAX_CONCURRENT=2"
ExecStart=/usr/bin/node --no-warnings /opt/assay/dist/server/index.js
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=full
ReadWritePaths=/var/lib/assay /var/log/assay
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

Then:

```bash
sudo useradd --system --create-home assay
sudo mkdir -p /var/lib/assay /var/log/assay
sudo chown -R assay:assay /var/lib/assay /var/log/assay /opt/assay
sudo systemctl daemon-reload
sudo systemctl enable --now assay
```

## Reverse proxy (optional)

Assay sets `Strict-Transport-Security` only when `ASSAY_PUBLIC_URL` starts with `https://`. If you terminate TLS upstream, set `ASSAY_TRUST_PROXY=1` and `ASSAY_PUBLIC_URL=https://assay.example.com`. The Host-header allowlist automatically includes the public URL hostname; add more via `ASSAY_ALLOWED_HOSTS`.

Example nginx snippet:

```nginx
location / {
  proxy_pass http://127.0.0.1:4310;
  proxy_set_header Host $host;
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_set_header X-Forwarded-For $remote_addr;
}
```

## Data directory layout

```
<data-dir>/
  assay.db            # SQLite database (WAL mode)
  keys/
    attestation-ed25519.pem      # Ed25519 private key (600)
    attestation-ed25519.pub.pem  # public key (644)
  runs/               # sandbox run directories (kept if ASSAY_KEEP_RUNS=1)
  tmp/                # temporary extract/detonation dirs
```

Back up `assay.db` and `keys/`. The signing key is used to sign review/decision attestations; losing it means previously signed attestations cannot be re-verified against a new key (historical signatures remain valid against the old public key if you preserve it).

## Upgrade

```bash
git pull
npm install
npm run build
sudo systemctl restart assay
```

## Known operational notes

- `node:sqlite` is experimental in Node 22; startup uses `--no-warnings` to suppress the SQLite experimental warning.
- Local npm prints `Unknown global config "python"` — harmless and unrelated.
- Without `bwrap`, sandbox-backed reviews fail; static-only review still works for hook-less packages.
- The sandbox CA and observer are ephemeral per data dir; canary capture requires the sandbox to actually run (bubblewrap + network namespace).
- macOS: no `bwrap` → sandbox detonation unavailable; static analysis only.
- Windows: use WSL2; native Windows is not supported.
