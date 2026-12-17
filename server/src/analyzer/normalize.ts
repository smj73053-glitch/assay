import { Capability, NormalizedBehavior, SandboxEvent, Severity, StaticReport } from '../types.js';

const SECRET_PATH_RE = /(\.npmrc|\.aws[\\/]|\.ssh[\\/](id_|authorized_keys|config)|\.git-credentials|\.netrc|\.docker[\\/]config\.json|\.kube[\\/]config|\.config[\\/]gcloud|\.config[\\/]gh|\.pypirc|\.env($|[.\\/])|application_default_credentials|id_rsa|id_ed25519|credentials\.json)/i;
const SECRET_ENV_RE = /(TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|API_KEY|APIKEY|PRIVATE_KEY|AWS_|GCP_|AZURE_|GITHUB_|NPM_|OPENAI_|ANTHROPIC_|DATABASE_URL)/i;
// npm injects many non-secret npm_* variables into lifecycle scripts; never treat those as secrets.
const BENIGN_NPM_ENV_RE = /^(npm_config_|npm_package_|npm_lifecycle_|npm_execpath|npm_node_execpath|npm_command)/i;
function isSecretEnvKey(key: string): boolean {
  return SECRET_ENV_RE.test(key) && !BENIGN_NPM_ENV_RE.test(key);
}
const PERSIST_PATH_RE = /(^|\/)(\.bashrc|\.bash_profile|\.profile|\.zshrc|\.zprofile|\.npmrc|\.gitconfig|\.config\/autostart\/|\.config\/systemd\/|\.ssh\/authorized_keys|\.local\/bin\/|crontab|\.config\/cron)/i;
const METADATA_HOSTS = new Set(['169.254.169.254', 'metadata.google.internal', 'metadata.goog.com', '169.254.170.2', '100.100.100.200', 'fd00:ec2::254']);
const SUSPICIOUS_BINS = new Set(['curl', 'wget', 'nc', 'ncat', 'netcat', 'socat', 'trufflehog', 'scp', 'sftp', 'ftp', 'telnet', 'tftp', 'bash', 'sh', 'zsh', 'dash', 'pwsh', 'powershell', 'base64', 'xxd', 'openssl']);
const ALT_RUNTIMES = new Set(['bun', 'deno', 'tsx', 'ts-node']);
const DOWNLOAD_BINS = new Set(['curl', 'wget', 'fetch', 'tftp', 'nc']);
const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
const IPV6_RE = /^\[?[0-9a-f:]+\]?$/i;

export interface NormalizeInput {
  events: SandboxEvent[];
  staticReport: StaticReport;
  integrity: { eventLogPresent: boolean; observerReady: boolean; nodeShimLoaded: boolean; pythonShimLoaded: boolean };
  parseErrors: number;
  homeChanges: NormalizedBehavior['homeChanges'];
  packageWrites: string[];
}

function baseName(p: string): string {
  const s = p.replace(/\\/g, '/');
  return s.slice(s.lastIndexOf('/') + 1);
}

function pushEv(map: Map<string, { cap: Capability }>, key: string, meta: Omit<Capability, 'key' | 'count' | 'evidence'>, evidence: string): void {
  const existing = map.get(key);
  if (existing) {
    existing.cap.count++;
    if (existing.cap.evidence.length < 8 && !existing.cap.evidence.includes(evidence)) existing.cap.evidence.push(evidence);
  } else {
    map.set(key, { cap: { ...meta, key, count: 1, evidence: [evidence] } });
  }
}

function cleanHost(raw: unknown): string {
  let h = String(raw || '').trim().toLowerCase();
  if (!h) return '';
  if (h.startsWith('unix:')) return '';
  // Handle full URLs produced by the Node fetch/request wrapper.
  if (h.includes('://')) {
    try {
      h = new URL(h).hostname;
    } catch {
      /* keep */
    }
  }
  h = h.replace(/^\[|\]$/g, '').replace(/:\d+$/, '');
  if (!h || h === 'localhost' || h === '127.0.0.1' || h === '::1') return '';
  return h;
}

export function normalizeBehavior(input: NormalizeInput): NormalizedBehavior {
  const { events, staticReport, integrity, parseErrors, homeChanges, packageWrites } = input;
  const caps = new Map<string, { cap: Capability }>();
  const domains = new Set<string>();
  const ips = new Set<string>();
  const secretReads = new Set<string>();
  const secretEnvReads = new Set<string>();
  const tlsSni = new Set<string>();
  const suspiciousSpawns: string[] = [];
  const spawns: { cmd: string; args: string[] }[] = [];
  const httpRequests: NormalizedBehavior['indicators']['httpRequests'] = [];
  const downloads = new Set<string>();
  const alternateRuntime = new Set<string>();
  const canaryLabels = new Set<string>();
  const persistenceWrites = new Set<string>();
  const bySource: Record<string, number> = {};
  const byType: Record<string, number> = {};
  let metadataAccess = false;
  let propagation = false;
  let obfuscation = staticReport.findings.some((f) => f.category === 'obfuscation');

  const noteHost = (raw: unknown): string => {
    const h = cleanHost(raw);
    if (!h) return '';
    if (IPV4_RE.test(h) || (h.includes(':') && IPV6_RE.test(h))) ips.add(h);
    else if (/^[a-z0-9.-]+$/.test(h)) domains.add(h);
    if (METADATA_HOSTS.has(h)) metadataAccess = true;
    return h;
  };

  for (const ev of events) {
    if (!ev || typeof ev.t !== 'string') continue;
    bySource[ev.src || 'unknown'] = (bySource[ev.src || 'unknown'] || 0) + 1;
    byType[ev.t] = (byType[ev.t] || 0) + 1;

    switch (ev.t) {
      case 'fs.read': {
        const p = String(ev.path || '');
        if (SECRET_PATH_RE.test(p)) {
          secretReads.add(p);
          pushEv(caps, 'credential.file.read', { label: 'Reads credential files', category: 'credentials', severity: 'high' }, `${p} (${ev.via || ev.src})`);
        }
        break;
      }
      case 'env.read':
      case 'env.has': {
        const key = String(ev.key || '');
        if (isSecretEnvKey(key)) {
          secretEnvReads.add(key);
          pushEv(caps, 'secret.env.read', { label: 'Reads secret environment variables', category: 'credentials', severity: 'high' }, key);
        }
        break;
      }
      case 'dns': {
        const h = noteHost(ev.host);
        if (h) pushEv(caps, 'network.dns', { label: 'DNS resolution', category: 'network', severity: 'low' }, h);
        for (const c of (ev.canaries as string[] | undefined) || []) if (c) canaryLabels.add(c);
        break;
      }
      case 'connect': {
        const h = noteHost(ev.host);
        if (h) {
          pushEv(caps, 'network.connect', { label: 'Outbound socket connection', category: 'network', severity: 'medium' }, `${h}:${ev.port ?? '?'}`);
          if (METADATA_HOSTS.has(h)) pushEv(caps, 'cloud.metadata', { label: 'Cloud instance metadata access', category: 'credentials', severity: 'high' }, `${h}`);
        }
        break;
      }
      case 'tls.connect': {
        const h = noteHost(ev.servername || ev.host);
        if (h) pushEv(caps, 'network.tls', { label: 'TLS connection attempt', category: 'network', severity: 'medium' }, `${h}:${ev.port ?? 443}`);
        break;
      }
      case 'tls': {
        const sni = cleanHost(ev.sni);
        if (sni) {
          tlsSni.add(sni);
          noteHost(sni);
          pushEv(caps, 'network.tls', { label: 'TLS connection attempt', category: 'network', severity: 'medium' }, `${sni} (SNI captured)`);
        }
        for (const c of (ev.canaries as string[] | undefined) || []) if (c) canaryLabels.add(c);
        break;
      }
      case 'http.request': {
        const h = noteHost(ev.host);
        if (h) {
          pushEv(caps, 'network.http', { label: 'Outbound HTTP request', category: 'network', severity: 'medium' }, `${ev.method || 'GET'} ${h}${ev.path || ''}`);
          const path = String(ev.path || '');
          if (/\/user\/repos\b|\/orgs\/[^/]+\/repos\b/.test(path) && /post/i.test(String(ev.method || ''))) {
            propagation = true;
            pushEv(caps, 'propagation.publish', { label: 'Self-propagation via repository creation', category: 'propagation', severity: 'critical' }, `${ev.method} ${h}${path}`);
          }
        }
        break;
      }
      case 'http': {
        const host = cleanHost(ev.host) || String(ev.host || '').toLowerCase();
        const method = String(ev.method || 'GET');
        const path = String(ev.path || '');
        const canaries = (ev.canaries as string[] | undefined) || [];
        if (host) noteHost(host);
        for (const c of canaries) if (c) canaryLabels.add(c);
        httpRequests.push({ method, host: host || String(ev.host || ''), path, canaries });
        pushEv(caps, 'network.http', { label: 'Outbound HTTP request', category: 'network', severity: canaries.length ? 'critical' : 'medium' }, `${method} ${host}${path}`);
        if (method === 'CONNECT') pushEv(caps, 'network.tls', { label: 'TLS connection attempt', category: 'network', severity: 'medium' }, `CONNECT ${path}`);
        if (canaries.length) {
          pushEv(caps, 'canary.exfil', { label: 'Canary credential exfiltration confirmed', category: 'credentials', severity: 'critical' }, `${method} ${host}${path} → leaked ${canaries.join(', ')}`);
        }
        // Self-propagation via registry publish or GitHub repo creation API.
        if (/\/user\/repos(\/|$)|github\.com\/user\/repos/.test(path + ' ' + host) && /post/i.test(method)) {
          propagation = true;
          pushEv(caps, 'propagation.publish', { label: 'Self-propagation via repository creation', category: 'propagation', severity: 'critical' }, `${method} ${path}`);
        }
        if (/^\/?(?:-\/)?(?:npm\/)?.*(?:publish|user\/orgs)/i.test(path) && /(^|\.)registry\.npmjs\.org$/.test(host)) {
          propagation = true;
          pushEv(caps, 'propagation.publish', { label: 'Publishes to package registry', category: 'propagation', severity: 'critical' }, `${method} ${host}${path}`);
        }
        if (/(legacy\/|^\/?pypi$|upload)/i.test(path) && /(pypi\.org|pythonhosted\.org)$/.test(host) && /post|put/i.test(method)) {
          propagation = true;
          pushEv(caps, 'propagation.publish', { label: 'Publishes to package registry', category: 'propagation', severity: 'critical' }, `${method} ${host}${path}`);
        }
        if (path.includes('/latest/meta-data') || path.includes('/latest/api/token') || host === 'metadata.google.internal') metadataAccess = true;
        break;
      }
      case 'spawn': {
        const cmd = String(ev.cmd || '');
        const args: string[] = Array.isArray(ev.args) ? ev.args.map(String) : [];
        const b = baseName(cmd);
        // Ignore the sandbox's own harness plumbing (observer startup, timeout wrapper).
        if (
          ['seq', 'grep', 'sleep', 'timeout'].includes(b) ||
          (b.startsWith('python') && args.join(' ').includes('/opt/assay/observer.py'))
        ) {
          break;
        }
        spawns.push({ cmd, args });
        const joined = `${b} ${args.join(' ')}`;
        let suspicious = SUSPICIOUS_BINS.has(b) ? b : '';
        // shell -c <curl ...> or node -e "...curl..."
        const inline = args.join(' ');
        if (!suspicious && /(^|\s)(curl|wget|nc|ncat|socat|trufflehog)\s+/.test(inline)) suspicious = b || 'sh';
        if (suspicious) {
          suspiciousSpawns.push(joined.slice(0, 260));
          pushEv(caps, 'exec.spawn', { label: 'Spawns external processes', category: 'execution', severity: 'medium' }, joined.slice(0, 220));
        } else if (spawns.length <= 25 && b) {
          pushEv(caps, 'exec.spawn', { label: 'Spawns external processes', category: 'execution', severity: 'low' }, joined.slice(0, 220));
        }
        if (ALT_RUNTIMES.has(b)) {
          alternateRuntime.add(b);
          pushEv(caps, 'evasion.alt-runtime', { label: 'Uses alternate JS runtime (inspection evasion)', category: 'evasion', severity: 'medium' }, joined.slice(0, 220));
        }
        const urlMatch = inline.match(/https?:\/\/[^\s'"]+/);
        if (DOWNLOAD_BINS.has(b) || (/(curl|wget)\s/.test(inline) && urlMatch)) {
          const target = urlMatch ? urlMatch[0] : joined.slice(0, 180);
          downloads.add(target);
          pushEv(caps, 'exec.download', { label: 'Downloads content with a network utility', category: 'execution', severity: 'high' }, `${b} → ${target}`);
        }
        if (/\bnpm\s+(publish|whoami|token|owner|access)\b|\byarn\s+publish\b|\bpnpm\s+publish\b|\btwine\s+upload\b|\bgh\s+repo\s+create\b|\bgit\s+push\b/.test(inline) || (b === 'npm' && /^(publish|whoami|token|owner|access)$/.test(args[0] || ''))) {
          propagation = true;
          pushEv(caps, 'propagation.publish', { label: 'Publishes or enumerates publishing credentials', category: 'propagation', severity: 'critical' }, joined.slice(0, 220));
        }
        if (/\btrufflehog\b/.test(inline) || b === 'trufflehog') {
          pushEv(caps, 'credential.harvest.tooling', { label: 'Runs secret-harvesting tooling', category: 'credentials', severity: 'high' }, joined.slice(0, 220));
        }
        break;
      }
      case 'fs.write': {
        const p = String(ev.path || '');
        if (/\/(\.ssh\/authorized_keys|\.config\/autostart\/|\.config\/systemd\/|crontab)/.test(p)) {
          persistenceWrites.add(p);
          pushEv(caps, 'persistence.write', { label: 'Writes persistence files', category: 'persistence', severity: 'high' }, p);
        }
        break;
      }
      default:
        break;
    }
  }

  // Home directory changes are ground truth independent of runtime shims.
  for (const ch of homeChanges) {
    const p = `~/${ch.path}`;
    if (PERSIST_PATH_RE.test(ch.path)) {
      persistenceWrites.add(p);
      pushEv(caps, 'persistence.write', { label: 'Writes persistence files', category: 'persistence', severity: ch.path.startsWith('.config/autostart') || ch.path.includes('authorized_keys') ? 'high' : 'medium' }, `${ch.change} ${p}`);
    } else if (ch.change !== 'deleted') {
      pushEv(caps, 'fs.home.write', { label: 'Modifies home directory outside the package', category: 'filesystem', severity: 'medium' }, `${ch.change} ${p}`);
    }
  }
  for (const p of packageWrites.slice(0, 20)) {
    pushEv(caps, 'fs.package.write', { label: 'Writes inside package directory', category: 'filesystem', severity: 'info' }, p);
  }

  // Static findings become capabilities too so behavior diffs cover static changes.
  for (const f of staticReport.findings) {
    if (f.category === 'obfuscation') pushEv(caps, 'evasion.obfuscation', { label: 'Obfuscated or hidden code', category: 'evasion', severity: f.severity }, `${f.rule} ${f.file || ''}`.trim());
  }

  // Credential + outbound network chain.
  const externalDomains = [...domains].filter((d) => !d.endsWith('.local'));
  if ((secretReads.size || secretEnvReads.size) && (externalDomains.length || ips.size || httpRequests.length || tlsSni.size)) {
    pushEv(caps, 'exfil.chain', { label: 'Credential access followed by outbound network', category: 'credentials', severity: 'critical' }, `${secretReads.size + secretEnvReads.size} secret source(s) + ${externalDomains.length + ips.size} destination(s)`);
  }

  if (metadataAccess) pushEv(caps, 'cloud.metadata', { label: 'Cloud instance metadata access', category: 'credentials', severity: 'high' }, 'metadata endpoint referenced');
  if (propagation) pushEv(caps, 'propagation.publish', { label: 'Publishes or enumerates publishing credentials', category: 'propagation', severity: 'critical' }, 'publish/repo-creation behavior observed');
  if (canaryLabels.size) pushEv(caps, 'canary.exfil', { label: 'Canary credential exfiltration confirmed', category: 'credentials', severity: 'critical' }, `Canary labels: ${[...canaryLabels].join(', ')}`);

  const sevOrder: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const capabilities = [...caps.values()].map((v) => v.cap).sort((a, b) => sevOrder[a.severity] - sevOrder[b.severity] || b.count - a.count);

  return {
    capabilities,
    indicators: {
      canaryExfil: canaryLabels.size > 0,
      canaryLabels: [...canaryLabels],
      secretReads: [...secretReads],
      secretEnvReads: [...secretEnvReads],
      domains: [...domains].sort(),
      ips: [...ips].sort(),
      httpRequests: httpRequests.slice(0, 60),
      spawns: spawns.slice(0, 80),
      suspiciousSpawns: [...new Set(suspiciousSpawns)].slice(0, 30),
      metadataAccess,
      persistenceWrites: [...persistenceWrites],
      propagation,
      obfuscation,
      downloads: [...downloads],
      tlsSni: [...tlsSni].sort(),
      alternateRuntime: [...alternateRuntime],
    },
    counts: { events: events.length, bySource, byType },
    integrity: { ...integrity, parseErrors },
    homeChanges: homeChanges.slice(0, 120),
    packageWrites: packageWrites.slice(0, 80),
  };
}
