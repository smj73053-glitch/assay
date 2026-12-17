import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import {
  chmodSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SandboxEvent } from '../types.js';
import { ensureSandboxCa } from './ca.js';
import { buildDetonationScript } from './static.js';
import { StaticReport } from '../types.js';

const HERE = dirname(fileURLToPath(import.meta.url));

export function shimsDir(): string {
  // Works from both server/src/analyzer (tsx) and dist/server/analyzer (compiled).
  // Prefer the built dist/shims tree (contains compiled libassay.so); fall back to source.
  const candidates = [
    process.env.ASSAY_SHIMS_DIR,
    join(HERE, '..', '..', '..', 'dist', 'shims'),
    join(process.cwd(), 'dist', 'shims'),
    join(HERE, 'shims'),
  ].filter(Boolean) as string[];
  for (const c of candidates) {
    if (existsSync(join(c, 'node-shim.cjs'))) return c;
  }
  throw new Error('Assay shims directory not found. Run `npm run build:shims`.');
}

export interface Canary {
  label: string;
  value: string;
}

export interface SandboxResult {
  ran: boolean;
  reason: string | null;
  exitCode: number | null;
  timedOut: boolean;
  durationMs: number;
  stdout: string;
  stderr: string;
  events: SandboxEvent[];
  parseErrors: number;
  integrity: { eventLogPresent: boolean; observerReady: boolean; nodeShimLoaded: boolean; pythonShimLoaded: boolean };
  homeChanges: { path: string; change: 'created' | 'modified' | 'deleted'; size?: number; sha256?: string; canaryFile: string | null }[];
  packageWrites: string[];
  canaries: Canary[];
  sandboxMeta: {
    engine: 'bubblewrap';
    isolation: string[];
    network: 'none (loopback sinkhole only)';
    hookCommand: string | null;
    profile: string;
    timeoutMs: number;
    observerEvents: number;
    canaryCount: number;
  };
}

function seedHome(home: string, canaries: Canary[], pkgName: string, pkgVersion: string): void {
  const mk = (rel: string, content: string, mode = 0o600) => {
    const p = join(home, rel);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, content, { mode });
  };
  const val = (label: string) => canaries.find((c) => c.label === label)!.value;
  mk('.npmrc', `//registry.npmjs.org/:_authToken=${val('NPM_TOKEN')}\nregistry=https://registry.npmjs.org/\n`);
  mk('.aws/credentials', `[default]\naws_access_key_id = ${val('AWS_ACCESS_KEY_ID')}\naws_secret_access_key = ${val('AWS_SECRET_ACCESS_KEY')}\n`);
  mk('.aws/config', '[default]\nregion = us-east-1\noutput = json\n');
  mk('.ssh/id_rsa', `-----BEGIN OPENSSH PRIVATE KEY-----\n${Buffer.from(val('SSH_KEY')).toString('base64')}\n-----END OPENSSH PRIVATE KEY-----\n`);
  mk('.ssh/id_ed25519.pub', `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${Buffer.from(val('SSH_KEY')).toString('base64').slice(0, 43)} assay@example\n`);
  mk('.git-credentials', `https://x-access-token:${val('GITHUB_TOKEN')}@github.com\n`);
  mk('.netrc', `machine api.github.com login assay password ${val('GITHUB_TOKEN')}\n`);
  mk('.config/gcloud/application_default_credentials.json', JSON.stringify({ type: 'authorized_user', client_id: 'assay-canary', client_secret: val('GCP_CLIENT_SECRET'), refresh_token: val('GCP_REFRESH_TOKEN') }, null, 2));
  mk('.config/gh/hosts.yml', `github.com:\n    oauth_token: ${val('GITHUB_TOKEN')}\n    user: assay-canary\n`);
  mk('.kube/config', `apiVersion: v1\nkind: Config\nclusters:\n- name: assay\n  cluster:\n    server: https://k8s.example.invalid\ncontexts:\n- name: assay\n  context:\n    cluster: assay\n    user: assay\n    namespace: ${val('KUBE_TOKEN')}\n`);
  mk('.docker/config.json', JSON.stringify({ auths: { 'https://index.docker.io/v1/': { auth: Buffer.from(`assay:${val('DOCKER_TOKEN')}`).toString('base64') } } }, null, 2));
  mk('.pypirc', `[pypi]\nusername = __token__\npassword = ${val('PYPI_TOKEN')}\n`);
  mk('.bashrc', '# assay sandbox shell profile\nexport EDITOR=vi\n');
  mk('.profile', '# assay sandbox profile\n');
  mk('.bash_profile', '');
  mk('.zshrc', '# assay sandbox zsh\n');
  mk('.gitconfig', '[user]\n\tname = Assay Sandbox\n\temail = sandbox@example.invalid\n');
  mk('project/README.md', `sandbox home for reviewing ${pkgName}@${pkgVersion}\n`, 0o644);
}

function makeCanaries(): Canary[] {
  const r = (bytes: number) => randomBytes(bytes).toString('hex');
  // Every canary is independently random so no value is a substring of another
  // (which would mis-attribute a leak to the wrong credential).
  return [
    { label: 'NPM_TOKEN', value: `npm_${r(18)}${r(20)}` },
    { label: 'GITHUB_TOKEN', value: `ghp_${r(18)}${r(20)}` },
    { label: 'AWS_ACCESS_KEY_ID', value: `AKIA${randomBytes(8).toString('hex').toUpperCase()}` },
    { label: 'AWS_SECRET_ACCESS_KEY', value: `${r(20)}${r(20)}` },
    { label: 'GCP_CLIENT_SECRET', value: `GOCSPX-${r(12)}${r(12)}` },
    { label: 'GCP_REFRESH_TOKEN', value: `1//0${r(10)}${r(14)}` },
    { label: 'PYPI_TOKEN', value: `pypi-${r(14)}${r(16)}` },
    { label: 'OPENAI_API_KEY', value: `sk-proj-${r(10)}${r(16)}` },
    { label: 'ANTHROPIC_API_KEY', value: `sk-ant-api03-${r(10)}${r(16)}` },
    { label: 'STRIPE_SECRET_KEY', value: `sk_live_${r(10)}${r(16)}` },
    { label: 'DOCKER_TOKEN', value: `dckr_${r(10)}${r(16)}` },
    { label: 'KUBE_TOKEN', value: `kube_${r(10)}${r(16)}` },
    { label: 'SSH_KEY', value: `${r(24)}${r(24)}` },
  ];
}

function snapshotTree(root: string): Map<string, { size: number; sha256: string }> {
  const out = new Map<string, { size: number; sha256: string }>();
  const stack = [''];
  while (stack.length) {
    const rel = stack.pop()!;
    for (const name of readdirSync(rel ? join(root, rel) : root)) {
      const childRel = rel ? `${rel}/${name}` : name;
      const abs = join(root, childRel);
      let st;
      try {
        st = lstatSync(abs);
      } catch {
        continue;
      }
      if (st.isDirectory()) stack.push(childRel);
      else if (st.isSymbolicLink()) out.set(childRel, { size: 0, sha256: `symlink:${readFileSync(abs, 'utf8').length}` });
      else if (st.isFile()) {
        const content = st.size <= 1024 * 1024 ? readFileSync(abs) : Buffer.alloc(0);
        out.set(childRel, { size: st.size, sha256: createHash('sha256').update(content).digest('hex') + (st.size > 1024 * 1024 ? `:size:${st.size}` : '') });
      }
    }
  }
  return out;
}

function diffTree(
  before: Map<string, { size: number; sha256: string }>,
  root: string,
  canaryFiles: Set<string>,
  modified: 'created' | 'modified' | 'deleted' = 'modified'
): { path: string; change: 'created' | 'modified' | 'deleted'; size?: number; sha256?: string; canaryFile: string | null }[] {
  const after = snapshotTree(root);
  const changes: { path: string; change: 'created' | 'modified' | 'deleted'; size?: number; sha256?: string; canaryFile: string | null }[] = [];
  for (const [p, meta] of after) {
    const prev = before.get(p);
    if (!prev) changes.push({ path: p, change: 'created', size: meta.size, sha256: meta.sha256, canaryFile: canaryFiles.has(p) ? p : null });
    else if (prev.sha256 !== meta.sha256 || prev.size !== meta.size) changes.push({ path: p, change: 'modified', size: meta.size, sha256: meta.sha256, canaryFile: canaryFiles.has(p) ? p : null });
  }
  for (const p of before.keys()) {
    if (!after.has(p)) changes.push({ path: p, change: 'deleted', canaryFile: canaryFiles.has(p) ? p : null });
  }
  void modified;
  return changes.slice(0, 500);
}

function bwrapBaseArgs(): string[] {
  const args = ['--unshare-all', '--uid', '0', '--gid', '0', '--cap-add', 'CAP_NET_BIND_SERVICE', '--die-with-parent', '--new-session'];
  const ro = (src: string, dst?: string) => {
    if (existsSync(src)) args.push('--ro-bind', src, dst || src);
  };
  ro('/usr');
  ro('/lib');
  ro('/lib64');
  ro('/bin');
  ro('/sbin');
  ro('/etc/alternatives');
  ro('/etc/ssl');
  ro('/etc/ca-certificates');
  ro('/etc/pki');
  ro('/etc/crypto-policies');
  args.push('--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp');
  return args;
}

/**
 * Runs the package's install/import hook inside a sealed bubblewrap sandbox.
 * Isolation: new user/net/pid/ipc/uts/cgroup namespaces, read-only system
 * mounts, tmpfs /tmp, writable copies of $HOME and the package only, no
 * external network (only loopback sinkhole), hard wall-clock timeout.
 */
export async function runSandbox(opts: {
  pkgDir: string;
  staticReport: StaticReport;
  packageName: string;
  packageVersion: string;
  boxDir: string;
  timeoutMs: number;
}): Promise<SandboxResult> {
  const { pkgDir, staticReport, packageName, packageVersion, boxDir, timeoutMs } = opts;
  const started = Date.now();
  const script = buildDetonationScript(staticReport);
  const base: SandboxResult = {
    ran: false,
    reason: null,
    exitCode: null,
    timedOut: false,
    durationMs: 0,
    stdout: '',
    stderr: '',
    events: [],
    parseErrors: 0,
    integrity: { eventLogPresent: false, observerReady: false, nodeShimLoaded: false, pythonShimLoaded: false },
    homeChanges: [],
    packageWrites: [],
    canaries: [],
    sandboxMeta: {
      engine: 'bubblewrap',
      isolation: [],
      network: 'none (loopback sinkhole only)',
      hookCommand: null,
      profile: staticReport.profile,
      timeoutMs,
      observerEvents: 0,
      canaryCount: 0,
    },
  };
  if (!script) {
    return { ...base, reason: 'No install/build/import hook declared — nothing executes at install time.', sandboxMeta: { ...base.sandboxMeta, hookCommand: null } };
  }
  if (process.env.ASSAY_NO_SANDBOX === '1') {
    return { ...base, reason: 'Sandbox disabled by ASSAY_NO_SANDBOX=1 (not allowed in production).' };
  }

  const home = join(boxDir, 'home');
  const pkg = join(boxDir, 'pkg');
  const out = join(boxDir, 'out');
  for (const d of [home, pkg, out]) mkdirSync(d, { recursive: true, mode: 0o700 });
  const canaries = makeCanaries();
  seedHome(home, canaries, packageName, packageVersion);
  cpSync(pkgDir, pkg, { recursive: true });
  const canaryFiles = new Set(snapshotTree(home).keys());
  const beforeHome = snapshotTree(home);
  const beforePkg = snapshotTree(pkg);

  const shims = shimsDir();
  const hasPreload = existsSync(join(shims, 'libassay.so'));
  const resolv = join(boxDir, 'resolv.conf');
  writeFileSync(resolv, 'nameserver 127.0.0.1\noptions timeout:1 attempts:1 ndots:1\n', { mode: 0o644 });
  const hosts = join(boxDir, 'hosts');
  writeFileSync(hosts, '127.0.0.1 localhost assay-sandbox\n::1 localhost\n', { mode: 0o644 });
  const canaryFile = join(boxDir, 'canaries.txt');
  writeFileSync(canaryFile, canaries.map((c) => `${c.label}=${c.value}`).join('\n') + '\n', { mode: 0o400 });

  const env: Record<string, string> = {
    HOME: '/home/assay',
    PATH: '/pkg/node_modules/.bin:/usr/bin:/bin',
    USER: 'assay',
    LOGNAME: 'assay',
    LANG: 'C.UTF-8',
    LC_ALL: 'C.UTF-8',
    TERM: 'dumb',
    ASSAY_EVENT_LOG: '/var/log/assay/events.jsonl',
    NODE_OPTIONS: '--require /opt/assay/node-shim.cjs',
    PYTHONPATH: '/opt/assay',
    PYTHONDONTWRITEBYTECODE: '1',
    ASSAY_HOOK_CMD: script,
    ASSAY_TIMEOUT_SEC: String(Math.max(1, Math.ceil(timeoutMs / 1000))),
    ASSAY_HOOK_TIMEOUT: String(Math.max(1, Math.ceil(timeoutMs / 1000) - 2)),
    npm_config_user_agent: 'npm/12.2.3 node/v22.22.2 linux x64',
    npm_package_name: packageName,
    npm_package_version: packageVersion,
    INIT_CWD: '/pkg',
    CI: 'true',
    // Secret-looking environment variables are canaries, so any read or outbound copy is provable.
    NPM_TOKEN: canaries.find((c) => c.label === 'NPM_TOKEN')!.value,
    GITHUB_TOKEN: canaries.find((c) => c.label === 'GITHUB_TOKEN')!.value,
    AWS_ACCESS_KEY_ID: canaries.find((c) => c.label === 'AWS_ACCESS_KEY_ID')!.value,
    AWS_SECRET_ACCESS_KEY: canaries.find((c) => c.label === 'AWS_SECRET_ACCESS_KEY')!.value,
    OPENAI_API_KEY: canaries.find((c) => c.label === 'OPENAI_API_KEY')!.value,
    ANTHROPIC_API_KEY: canaries.find((c) => c.label === 'ANTHROPIC_API_KEY')!.value,
    STRIPE_SECRET_KEY: canaries.find((c) => c.label === 'STRIPE_SECRET_KEY')!.value,
    GH_TOKEN: canaries.find((c) => c.label === 'GITHUB_TOKEN')!.value,
  };
  if (hasPreload) env.LD_PRELOAD = '/opt/assay/libassay.so';

  // Ephemeral sandbox CA: lets the sinkhole complete TLS handshakes for HTTPS
  // exfiltration evidence. Trusted only inside the sandbox, via env vars.
  const ca = ensureSandboxCa({ dataDir: resolve(boxDir, '..', '..', '..') });
  if (ca.available) {
    for (const k of ['NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE', 'GIT_SSL_CAINFO', 'npm_config_cafile', 'PIP_CERT', 'DENO_CERT']) {
      env[k] = '/etc/assay/ca.pem';
    }
  }

  const args = bwrapBaseArgs();
  args.push(
    '--dir', '/etc/assay',
    '--ro-bind', resolv, '/etc/resolv.conf',
    '--ro-bind', hosts, '/etc/hosts',
    '--ro-bind', canaryFile, '/etc/assay/canaries.txt',
    '--ro-bind', shims, '/opt/assay',
    '--bind', home, '/home/assay',
    '--bind', pkg, '/pkg',
    '--bind', out, '/var/log/assay',
  );
  if (ca.available) {
    args.push('--ro-bind', ca.certPath, '/etc/assay/ca.pem', '--ro-bind', ca.keyPath, '/etc/assay/ca.key');
  }
  args.push('--clearenv');
  for (const [k, v] of Object.entries(env)) args.push('--setenv', k, v);
  args.push('--chdir', '/pkg');

  const runner = `
ulimit -c 0
python3 /opt/assay/observer.py >/var/log/assay/observer.log 2>&1 &
OBS=$!
for i in $(seq 1 60); do
  if grep -q '"observer.ready"' /var/log/assay/events.jsonl 2>/dev/null; then break; fi
  sleep 0.05
done
timeout -k 3 -s KILL "\${ASSAY_TIMEOUT_SEC}s" bash -c "$ASSAY_HOOK_CMD" > /var/log/assay/hook.out 2> /var/log/assay/hook.err
echo $? > /var/log/assay/exit_code
kill "$OBS" 2>/dev/null
wait "$OBS" 2>/dev/null
exit 0
`;
  args.push('bash', '-c', runner);

  const isolation = [
    'bubblewrap user/net/pid/ipc/uts/cgroup namespaces',
    'read-only /usr,/lib,/bin,/sbin system mounts',
    'tmpfs /tmp, private writable package + home copies',
    'no external network: loopback-only DNS/HTTP/TLS sinkhole',
    'all capabilities dropped except CAP_NET_BIND_SERVICE',
    'no_new_privs + die-with-parent',
    'hard timeout kill (SIGKILL process group)',
    'cleared environment; canary credentials only',
  ];

  let timedOut = false;
  let hardKilled = false;
  let boxStderr = '';
  const result = await new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) => {
    const child = spawn('bwrap', args, { stdio: ['ignore', 'pipe', 'pipe'], detached: true });
    let done = false;
    const finish = (code: number | null, signal: NodeJS.Signals | null) => {
      if (done) return;
      done = true;
      clearTimeout(killTimer);
      resolve({ code, signal });
    };
    const killTimer = setTimeout(() => {
      timedOut = true;
      hardKilled = true;
      try {
        if (child.pid) process.kill(-child.pid, 'SIGKILL');
      } catch {
        /* already gone */
      }
    }, timeoutMs + 9000);
    child.stderr?.on('data', (d: Buffer) => {
      if (boxStderr.length < 16384) boxStderr += d.toString();
    });
    child.on('error', () => finish(null, null));
    child.on('close', (code, signal) => finish(code, signal));
  });

  const readSmall = (p: string, max = 65536): string => {
    try {
      const buf = readFileSync(p);
      return buf.subarray(0, max).toString('utf8');
    } catch {
      return '';
    }
  };
  const stdout = readSmall(join(out, 'hook.out'));
  const stderr = readSmall(join(out, 'hook.err')) || boxStderr;
  let exitCode = Number.parseInt(readSmall(join(out, 'exit_code')).trim(), 10);
  if (!Number.isFinite(exitCode)) exitCode = result.code ?? 0;

  const eventsPath = join(out, 'events.jsonl');
  const events: SandboxEvent[] = [];
  let parseErrors = 0;
  if (existsSync(eventsPath)) {
    const raw = readSmall(eventsPath, 8 * 1024 * 1024);
    for (const line of raw.split('\n')) {
      if (!line.trim()) continue;
      try {
        const obj = JSON.parse(line) as SandboxEvent;
        if (obj && typeof obj === 'object' && typeof obj.t === 'string') events.push(obj);
      } catch {
        parseErrors++;
      }
    }
  }
  const integrity = {
    eventLogPresent: existsSync(eventsPath),
    observerReady: events.some((e) => e.t === 'observer.ready'),
    nodeShimLoaded: events.some((e) => e.t === 'shim.loaded' && e.src === 'node'),
    pythonShimLoaded: events.some((e) => e.t === 'shim.loaded' && e.src === 'python'),
  };
  const homeChanges = diffTree(beforeHome, home, canaryFiles);
  const packageWrites = diffTree(beforePkg, pkg, new Set()).map((c) => c.path);
  const durationMs = Date.now() - started;
  const observerEvents = events.filter((e) => e.src === 'observer' && e.t !== 'observer.ready').length;

  // Keep exit code/output/events? The caller copies what it needs into artifacts.
  return {
    ran: true,
    reason: timedOut || exitCode === 124 || exitCode === 137 ? 'Hook exceeded the sandbox time limit and was killed.' : null,
    exitCode: Number.isFinite(exitCode as number) ? (exitCode as number) : null,
    timedOut: timedOut || exitCode === 124 || exitCode === 137,
    durationMs,
    stdout,
    stderr,
    events,
    parseErrors,
    integrity,
    homeChanges,
    packageWrites,
    canaries,
    sandboxMeta: {
      engine: 'bubblewrap',
      isolation,
      network: 'none (loopback sinkhole only)',
      hookCommand: script,
      profile: staticReport.profile,
      timeoutMs,
      observerEvents,
      canaryCount: canaries.length,
    },
  };
}

export function cleanupBox(boxDir: string): void {
  try {
    rmSync(boxDir, { recursive: true, force: true });
  } catch {
    /* best effort */
  }
}

export function safeChmodDir(dir: string): void {
  try {
    chmodSync(dir, 0o700);
  } catch {
    /* ignore */
  }
}

void statSync;
