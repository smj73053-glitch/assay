import { Finding, NormalizedBehavior, RiskReport, Severity, StaticReport, Verdict } from '../types.js';
import { clamp } from '../util.js';

const SEV_ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

const STATIC_WEIGHTS: Record<string, number> = {
  'static.encoded-payload': 18,
  'static.invisible-unicode': 14,
  'static.dynamic-exec': 8,
  'static.hex-obfuscation': 6,
  'static.hook-remote-exec': 18,
  'static.hook-encoded-command': 10,
  'static.escaping-symlink': 18,
  'static.pth-exec': 24,
  'static.credential-reference': 4,
  'static.implicit-native-build': 0,
  'static.pypi-build-backend': 4,
};

const STATIC_TACTIC: Record<string, string> = {
  'static.encoded-payload': 'Defense Evasion',
  'static.invisible-unicode': 'Defense Evasion',
  'static.dynamic-exec': 'Defense Evasion',
  'static.hex-obfuscation': 'Defense Evasion',
  'static.hook-remote-exec': 'Execution',
  'static.hook-encoded-command': 'Defense Evasion',
  'static.escaping-symlink': 'Privilege Escalation',
  'static.pth-exec': 'Persistence',
  'static.credential-reference': 'Credential Access',
  'static.pypi-build-backend': 'Execution',
  'static.implicit-native-build': 'Execution',
};

export function assessRisk(staticReport: StaticReport, behavior: NormalizedBehavior, opts: { timedOut?: boolean; sandboxRan?: boolean } = {}): RiskReport {
  const findings: Finding[] = [];
  let score = 0;
  const ind = behavior.indicators;

  // ---- static findings ----
  for (const f of staticReport.findings) {
    const weight = STATIC_WEIGHTS[f.rule] ?? 3;
    score += weight;
    findings.push({
      id: `S-${f.id}`,
      rule: f.rule,
      severity: f.severity,
      category: f.category,
      title: f.title,
      detail: f.detail,
      evidence: [f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : '', f.evidence || ''].filter(Boolean),
      tactic: STATIC_TACTIC[f.rule] || 'Execution',
    });
  }

  // ---- dynamic findings ----
  const add = (rule: string, severity: Severity, category: string, title: string, detail: string, evidence: string[], tactic: string, weight: number) => {
    score += weight;
    findings.push({ id: `D-${rule}`, rule, severity, category, title, detail, evidence: evidence.slice(0, 8), tactic });
  };

  if (ind.canaryExfil) {
    add(
      'canary.exfil',
      'critical',
      'credentials',
      'Canary credential exfiltration confirmed',
      `Sandbox canary values (${ind.canaryLabels.join(', ')}) appeared in outbound data captured by the recording sinkhole. This is direct proof the hook harvested and transmitted credentials.`,
      ind.httpRequests.filter((r) => r.canaries.length).map((r) => `${r.method} ${r.host}${r.path} → ${r.canaries.join(', ')}`),
      'Exfiltration',
      70
    );
  }
  if (ind.secretReads.length) {
    add(
      'credential.file.read',
      'high',
      'credentials',
      'Hook reads credential files',
      `The install hook opened ${ind.secretReads.length} sensitive path(s) in the sandbox home directory.`,
      ind.secretReads,
      'Credential Access',
      16
    );
  }
  if (ind.secretEnvReads.length) {
    add(
      'secret.env.read',
      'high',
      'credentials',
      'Hook reads secret environment variables',
      `The hook accessed ${ind.secretEnvReads.length} secret-bearing environment variable(s).`,
      ind.secretEnvReads,
      'Credential Access',
      12
    );
  }
  if (ind.metadataAccess) {
    add(
      'cloud.metadata',
      'high',
      'credentials',
      'Cloud instance metadata access attempt',
      'The hook tried to reach a cloud instance metadata service (169.254.169.254 / metadata.google.internal / Alibaba metadata IP). Shai-Hulud 2.0 and CanisterSprawl use this to steal workload IAM credentials.',
      [...ind.ips, ...ind.domains].filter((h) => /169\.254\.|metadata|100\.100\.100\.200/i.test(h)),
      'Credential Access',
      38
    );
  }
  if (ind.secretReads.length || ind.secretEnvReads.length) {
    if (ind.domains.length || ind.ips.length || ind.tlsSni.length || ind.httpRequests.length) {
      add(
        'exfil.chain',
        'critical',
        'exfiltration',
        'Credential access combined with outbound network activity',
        'The same hook both read credential material and attempted outbound network communication. This is the canonical data-exfiltration chain.',
        [...ind.httpRequests.slice(0, 3).map((r) => `${r.method} ${r.host}${r.path}`), ...ind.domains.slice(0, 4), ...ind.ips.slice(0, 3)],
        'Exfiltration',
        18
      );
    }
  }
  if (ind.propagation) {
    add(
      'propagation.publish',
      'critical',
      'propagation',
      'Worm-like self-propagation behavior',
      'The hook attempted to publish packages, enumerate publishing tokens, or create GitHub repositories. This is how Shai-Hulud and CanisterSprawl spread from one compromised token to hundreds of packages.',
      [...ind.suspiciousSpawns.filter((s) => /publish|whoami|repo|push|token/i.test(s)).slice(0, 4), ...ind.httpRequests.filter((r) => /publish|repos/i.test(r.path)).map((r) => `${r.method} ${r.host}${r.path}`)],
      'Lateral Movement',
      45
    );
  }
  if (ind.persistenceWrites.length) {
    add(
      'persistence.write',
      'high',
      'persistence',
      'Hook writes persistence or shell-initialization files',
      'The hook created or modified files outside the package that survive the install: shell profiles, autostart entries, or credential configuration.',
      ind.persistenceWrites,
      'Persistence',
      28
    );
  }
  const suspiciousHomeWrites = behavior.homeChanges.filter((c) => c.change !== 'deleted' && c.canaryFile === null && !/\.npmrc|\.bashrc|\.profile|\.zshrc|\.gitconfig/.test(c.path));
  if (suspiciousHomeWrites.length) {
    add(
      'fs.home.write',
      'medium',
      'filesystem',
      'Hook writes files into the user home directory',
      `Install scripts should not need to create or modify files in $HOME. ${suspiciousHomeWrites.length} file(s) were added or changed.`,
      suspiciousHomeWrites.map((c) => `${c.change} ~/${c.path}`),
      'Persistence',
      8
    );
  }
  if (ind.downloads.length) {
    add(
      'exec.download',
      'high',
      'execution',
      'Hook downloads remote content at install time',
      'The hook spawned a network utility to fetch content. Post-install downloads bypass registry integrity and can serve different payloads per victim.',
      ind.downloads,
      'Command and Control',
      14
    );
  }
  const external = [...new Set([...ind.domains, ...ind.ips])];
  const httpHosts = new Set(ind.httpRequests.map((r) => r.host).filter(Boolean));
  if (external.length || httpHosts.size) {
    add(
      'network.external',
      'medium',
      'network',
      'Outbound network activity during install',
      `The hook resolved ${ind.domains.length} domain(s), contacted ${ind.ips.length} IP(s), and made ${ind.httpRequests.length} HTTP request(s). Compare destinations against the policy allowlist and the previous release.`,
      [...new Set([...ind.tlsSni, ...ind.domains, ...ind.ips, ...httpHosts])].slice(0, 10),
      'Command and Control',
      ind.canaryExfil ? 0 : 8
    );
  }
  if (ind.alternateRuntime.length) {
    add(
      'evasion.alt-runtime',
      'medium',
      'evasion',
      'Hook installs or uses an alternate JavaScript runtime',
      `The hook invoked ${ind.alternateRuntime.join(', ')}. Shai-Hulud 2.0 installs Bun specifically to run an obfuscated payload outside Node.js monitoring.`,
      ind.alternateRuntime,
      'Defense Evasion',
      6
    );
  }
  if (behavior.counts.events > 0 && !behavior.integrity.observerReady) {
    findings.push({
      id: 'D-observer-missing',
      rule: 'sandbox.observer-missing',
      severity: 'low',
      category: 'provenance',
      title: 'Network observation plane did not report readiness',
      detail: 'The in-sandbox DNS/HTTP sinkhole did not emit its ready event. Network evidence may be incomplete; rely on runtime shim events and home-directory diff.',
      evidence: [],
    });
  }
  if (opts.timedOut) {
    add(
      'sandbox.timeout',
      'medium',
      'provenance',
      'Hook exceeded the sandbox time limit',
      'The hook ran until it was killed. Long-running or sleeping install hooks are unusual and can hide delayed behavior; review manually.',
      [],
      'Execution',
      6
    );
  }

  findings.sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || a.rule.localeCompare(b.rule));
  score = clamp(Math.round(score), 0, 100);

  let verdict: Verdict = 'allow';
  if (score >= 70) verdict = 'block';
  else if (score >= 25) verdict = 'review';

  // A proven canary leak or propagation is always a block regardless of arithmetic.
  if (ind.canaryExfil || ind.propagation || (ind.metadataAccess && (ind.secretReads.length || ind.secretEnvReads.length))) verdict = 'block';
  // No findings at all is an allow.
  if (!opts.sandboxRan && !findings.some((f) => f.severity !== 'info')) verdict = 'allow';

  const top = findings.filter((f) => f.severity !== 'info').slice(0, 3);
  let summary: string;
  if (!findings.length) summary = 'No install or build hook executes code. Nothing to detain.';
  else if (verdict === 'allow') summary = `Allowed: ${top[0]?.title || 'only informational findings'}.`;
  else if (verdict === 'review') summary = `Review needed: ${top.map((f) => f.title).join('; ')}.`;
  else summary = `Blocked: ${top.map((f) => f.title).join('; ')}.`;

  return { score, verdict, findings, summary };
}

export function severityCounts(findings: Finding[]): Record<Severity, number> {
  const out: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) out[f.severity]++;
  return out;
}
