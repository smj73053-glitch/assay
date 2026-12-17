import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, readdirSync, readlinkSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { Ecosystem, HookSpec, StaticFinding, StaticReport } from '../types.js';

const MAX_FILES = 8000;
const MAX_SCAN_BYTES = 512 * 1024;
const TEXT_EXT = /\.(c|m)?(j|t)sx?$|\.py$|\.sh$|\.bash$|\.zsh$|\.ps1$|\.rb$|\.pl$|\.txt$|\.json$|\.toml$|\.ya?ml$|\.gyp$|\.pth$|\.cfg$|\.ini$/i;

const INVISIBLE_RANGES: [number, number, string][] = [
  [0xe0000, 0xe007f, 'Unicode Tag characters (ASCII smuggling)'],
  [0xe000, 0xf8ff, 'Private Use Area characters'],
  [0x200b, 0x200f, 'zero-width / bidi marks'],
  [0x202a, 0x202e, 'bidi override controls'],
  [0x2060, 0x2064, 'invisible word joiners'],
  [0x2066, 0x2069, 'bidi isolate controls'],
  [0xfe00, 0xfe0f, 'variation selectors'],
  [0x00ad, 0x00ad, 'soft hyphen'],
];

const SENSITIVE_REF_RE = /(\.npmrc|\.aws\/credentials|\.ssh\/id_(rsa|ed25519)|\.git-credentials|\.config\/gcloud|application_default_credentials|169\.254\.169\.254|metadata\.google\.internal|GITHUB_TOKEN|NPM_TOKEN|AWS_SECRET_ACCESS_KEY|npm publish|webhook\.site|api\.github\.com\/user\/repos|trufflehog)/g;

function shannonEntropy(s: string): number {
  if (!s.length) return 0;
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) || 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function walkFiles(root: string): { files: { path: string; size: number; sha256: string; link?: string }[]; skipped: string[] } {
  const out: { path: string; size: number; sha256: string; link?: string }[] = [];
  const skipped: string[] = [];
  const stack: string[] = [''];
  while (stack.length) {
    const rel = stack.pop()!;
    if (out.length >= MAX_FILES) {
      skipped.push(`file limit (${MAX_FILES}) reached`);
      break;
    }
    let entries: string[];
    try {
      entries = readdirSync(rel ? join(root, rel) : root);
    } catch {
      continue;
    }
    entries.sort();
    for (const name of entries) {
      const childRel = rel ? `${rel}/${name}` : name;
      const abs = join(root, childRel);
      let st;
      try {
        st = lstatSync(abs);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) {
        let target = '';
        try {
          target = readlinkSync(abs);
        } catch {
          /* ignore */
        }
        out.push({ path: childRel, size: 0, sha256: createHash('sha256').update(`symlink:${target}`).digest('hex'), link: target });
        continue;
      }
      if (st.isDirectory()) {
        if (name === 'node_modules' || name === '.git') {
          skipped.push(`${childRel}/ (not scanned)`);
          continue;
        }
        stack.push(childRel);
      } else if (st.isFile()) {
        if (st.size > 8 * 1024 * 1024) {
          skipped.push(`${childRel} (${st.size} bytes exceeds scan cap)`);
          out.push({ path: childRel, size: st.size, sha256: 'oversize-not-hashed' });
          continue;
        }
        let buf: Buffer;
        try {
          buf = readFileSync(abs);
        } catch {
          continue;
        }
        out.push({ path: childRel, size: st.size, sha256: createHash('sha256').update(buf).digest('hex') });
      } else {
        skipped.push(`${childRel} (special file)`);
      }
    }
  }
  out.sort((a, b) => a.path.localeCompare(b.path));
  return { files: out, skipped };
}

function scanTextFile(relPath: string, text: string, findings: StaticFinding[], sourceLines: Map<string, string[]>): void {
  const lines = text.split(/\r?\n/);
  sourceLines.set(relPath, lines);

  // Invisible Unicode scan
  let lineNo = 0;
  let invisibleCount = 0;
  let firstLine = 0;
  let firstCol = 0;
  let kinds = new Set<string>();
  for (let li = 0; li < lines.length; li++) {
    const line = lines[li];
    for (let ci = 0; ci < line.length; ci++) {
      const cp = line.codePointAt(ci)!;
      const hit = INVISIBLE_RANGES.find(([lo, hi]) => cp >= lo && cp <= hi);
      if (hit) {
        invisibleCount++;
        kinds.add(hit[2]);
        if (!firstLine) {
          firstLine = li + 1;
          firstCol = ci + 1;
        }
        if (cp > 0xffff) ci++; // surrogate pair
      }
    }
    lineNo = li + 1;
  }
  if (invisibleCount > 0) {
    const hexes = [...new Set(text.match(/[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ue000-\uf8ff\ufe00-\ufe0f]/gu) || [])].slice(0, 8).map((c) => 'U+' + c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0'));
    findings.push({
      id: `inv-${relPath}-${firstLine}`,
      rule: 'static.invisible-unicode',
      severity: invisibleCount >= 4 ? 'high' : 'medium',
      category: 'evasion',
      title: `Invisible Unicode payload characters in ${relPath}`,
      detail: `Found ${invisibleCount} invisible code point(s) (${[...kinds].join('; ')}). The Glassworm campaign hides executable payloads in seemingly empty strings this way.`,
      file: relPath,
      line: firstLine,
      evidence: `${hexes.join(' ')} — first at line ${firstLine}:${firstCol} (snippet omitted: invisible by design)`,
    });
  }
  void lineNo;

  // Base64 + dynamic execution
  const b64Match = text.match(/[A-Za-z0-9+/]{180,}={0,2}/);
  const b64Long = b64Match ? b64Match[0] : null;
  const hasDynamicExec = /\beval\s*\(|new\s+Function\s*\(|Function\s*\(\s*["'`]|\bexec\s*\(\s*(atob|base64|Buffer\.from|__import__\s*\(\s*['"]base64)/.test(text) || /Buffer\.from\s*\([^)]{0,80}['"]base64['"]\s*\)/.test(text) || /base64\.(b64decode|decodebytes)/.test(text);
  if (b64Long && hasDynamicExec) {
    const idx = text.indexOf(b64Long);
    const line = text.slice(0, idx).split('\n').length;
    findings.push({
      id: `b64-${relPath}-${line}`,
      rule: 'static.encoded-payload',
      severity: 'high',
      category: 'obfuscation',
      title: `Encoded payload with dynamic execution in ${relPath}`,
      detail: `A ${b64Long.length}-character base64-like blob (entropy ${shannonEntropy(b64Long).toFixed(2)} bits/char) appears in a file that decodes and evaluates code at runtime.`,
      file: relPath,
      line,
      evidence: b64Long.slice(0, 72) + '…' + b64Long.slice(-16),
    });
  } else if (hasDynamicExec && /atob\s*\(|fromCharCode|base64\.(b64decode|decodebytes)|Buffer\.from/.test(text)) {
    const line = text.slice(0, Math.max(0, text.search(/eval\s*\(|new\s+Function|Function\s*\(|b64decode/))).split('\n').length || 1;
    findings.push({
      id: `dyn-${relPath}-${line}`,
      rule: 'static.dynamic-exec',
      severity: 'medium',
      category: 'obfuscation',
      title: `Dynamic code evaluation of decoded content in ${relPath}`,
      detail: 'Runtime decoding is combined with eval/Function/b64decode. Legitimate install scripts rarely need this.',
      file: relPath,
      line,
      evidence: (lines[line - 1] || '').trim().slice(0, 200),
    });
  }

  // Dense hex escapes (common JS obfuscator output)
  const hexMatch = text.match(/\\x[0-9a-fA-F]{2}/g) || [];
  if (hexMatch.length > 80) {
    const idx = text.indexOf(hexMatch[0] ?? '\\x');
    findings.push({
      id: `hex-${relPath}`,
      rule: 'static.hex-obfuscation',
      severity: 'medium',
      category: 'obfuscation',
      title: `Dense hex-escaped strings in ${relPath}`,
      detail: `${hexMatch.length} \\xNN escapes in one file — typical of packers used to hide string tables from static scanners.`,
      file: relPath,
      line: text.slice(0, Math.max(0, idx)).split('\n').length,
      evidence: lines[text.slice(0, idx).split('\n').length - 1]?.trim().slice(0, 160),
    });
  }

  // Static references to credential material or exfil infrastructure
  const refs = new Set<string>();
  let m: RegExpExecArray | null;
  SENSITIVE_REF_RE.lastIndex = 0;
  while ((m = SENSITIVE_REF_RE.exec(text)) && refs.size < 12) refs.add(m[0]);
  if (refs.size > 0) {
    const idx = text.search(SENSITIVE_REF_RE) || 0;
    const line = text.slice(0, idx).split('\n').length;
    findings.push({
      id: `ref-${relPath}`,
      rule: 'static.credential-reference',
      severity: refs.has('169.254.169.254') || refs.has('webhook.site') || refs.has('trufflehog') ? 'high' : 'medium',
      category: 'credentials',
      title: `Credential or exfiltration reference in ${relPath}`,
      detail: `Source references ${refs.size} credential/exfiltration indicator(s): ${[...refs].join(', ')}. Static indicator only — the sandbox run determines whether it executes.`,
      file: relPath,
      line,
      evidence: (lines[line - 1] || '').trim().slice(0, 200),
    });
  }
}

export function analyzeStatic(root: string, ecosystem: Ecosystem): StaticReport {
  const findings: StaticFinding[] = [];
  const hooks: HookSpec[] = [];
  const skipped: string[] = [];
  const { files, skipped: walkSkipped } = walkFiles(root);
  skipped.push(...walkSkipped);
  const sourceLines = new Map<string, string[]>();

  let profile: StaticReport['profile'] = 'none';
  let pkgJson: Record<string, unknown> | null = null;
  let hasBindingGyp = false;
  const pthFiles: StaticReport['pthFiles'] = [];

  for (const f of files) {
    if (f.link && (f.link.startsWith('/') || f.link.split(/[\\/]/).includes('..'))) {
      findings.push({
        id: `symlink-${f.path}`,
        rule: 'static.escaping-symlink',
        severity: 'high',
        category: 'filesystem',
        title: `Archive contains a symlink escaping the package: ${f.path}`,
        detail: `Symlink target "${f.link}" resolves outside the package root. This can be used to overwrite or read host files during install.`,
        file: f.path,
        evidence: `-> ${f.link}`,
      });
    }
    if (f.sha256 === 'oversize-not-hashed') continue;
    if (f.path === 'package.json') {
      try {
        pkgJson = JSON.parse(readFileSync(join(root, f.path), 'utf8')) as Record<string, unknown>;
      } catch {
        findings.push({
          id: 'pkg-json-invalid',
          rule: 'static.invalid-package-json',
          severity: 'medium',
          category: 'provenance',
          title: 'package.json is not valid JSON',
          detail: 'A malformed manifest can confuse tooling and hide scripts from review.',
          file: 'package.json',
        });
      }
    }
    if (f.path === 'binding.gyp') hasBindingGyp = true;
    if (!TEXT_EXT.test(f.path) || f.size > MAX_SCAN_BYTES) continue;
    let text: string;
    try {
      text = readFileSync(join(root, f.path), 'utf8');
    } catch {
      continue;
    }
    scanTextFile(f.path, text, findings, sourceLines);

    if (ecosystem === 'pypi' && f.path.endsWith('.pth')) {
      const lines = text.split(/\r?\n/).map((raw, i) => ({ line: i + 1, text: raw, executable: /^\s*import[\s;]/.test(raw) }));
      pthFiles.push({ file: f.path, lines: lines.filter((l) => l.text.trim().length > 0) });
      for (const l of lines) {
        if (l.executable) {
          findings.push({
            id: `pth-${f.path}-${l.line}`,
            rule: 'static.pth-exec',
            severity: 'high',
            category: 'execution',
            title: `Executable .pth line in ${f.path}`,
            detail: 'Python executes any .pth line beginning with "import" every time site-packages is processed — before the package is deliberately imported. This is the LiteLLM (March 2026) persistence vector.',
            file: f.path,
            line: l.line,
            evidence: l.text.trim().slice(0, 200),
          });
        }
      }
    }
  }

  // ---- npm hook extraction ----
  if (ecosystem === 'npm') {
    const scripts = (pkgJson?.scripts || {}) as Record<string, string>;
    for (const ev of ['preinstall', 'install', 'postinstall', 'prepare']) {
      if (typeof scripts[ev] === 'string' && scripts[ev].trim()) {
        hooks.push({ event: ev, command: scripts[ev], source: 'package.json' });
      }
    }
    if (hooks.length === 0 && hasBindingGyp) {
      hooks.push({ event: 'install', command: 'node-gyp rebuild', source: 'implicit-node-gyp' });
      findings.push({
        id: 'implicit-node-gyp',
        rule: 'static.implicit-native-build',
        severity: 'info',
        category: 'execution',
        title: 'Implicit native build via binding.gyp',
        detail: 'No install script is declared, but npm runs `node-gyp rebuild` automatically when binding.gyp is present (still blocked by npm v12 allowScripts unless approved).',
        file: 'binding.gyp',
      });
    }
    if (hooks.length > 0) profile = (scripts.postinstall && /node-gyp|gyp/.test(scripts.postinstall)) || (hasBindingGyp && hooks[0].source === 'implicit-node-gyp') ? 'npm-native-build' : 'npm-install-hook';
    for (const h of hooks) {
      const cmd = h.command;
      if (/\b(curl|wget)\b[^|;&]*\|\s*(bash|sh|node|python)|bash\s+-c\s+["']?\$\(\s*(curl|wget)/.test(cmd)) {
        findings.push({
          id: `hook-download-${h.event}`,
          rule: 'static.hook-remote-exec',
          severity: 'high',
          category: 'execution',
          title: `${h.event} script pipes a remote download into an interpreter`,
          detail: 'The lifecycle hook downloads and executes code at install time, defeating registry integrity for anything after the first fetch.',
          file: 'package.json',
          evidence: cmd.slice(0, 200),
        });
      }
      if (/\b(base64|xxd|openssl enc)\b[^|]*\|\s*(sh|bash|node|python)|\beval\b|\$\(.*base64/.test(cmd)) {
        findings.push({
          id: `hook-obf-${h.event}`,
          rule: 'static.hook-encoded-command',
          severity: 'medium',
          category: 'obfuscation',
          title: `${h.event} script decodes or evaluates a hidden command`,
          detail: 'The lifecycle hook itself is obfuscated in package.json, hiding intent from lockfile/script reviewers.',
          file: 'package.json',
          evidence: cmd.slice(0, 200),
        });
      }
    }
  }

  // ---- PyPI ----
  if (ecosystem === 'pypi') {
    if (pthFiles.some((p) => p.lines.some((l) => l.executable))) {
      profile = 'pypi-site';
      hooks.push({ event: 'site', command: "python3 -c \"import site; site.addsitedir('/pkg/site-packages')\"", source: 'pypi-pth' });
    }
    const setupPy = files.find((f) => f.path === 'setup.py' || f.path.endsWith('/setup.py'));
    if (setupPy) {
      hooks.push({ event: 'build', command: 'python3 setup.py --name', source: 'pypi-build' });
      findings.push({
        id: 'pypi-setup-py',
        rule: 'static.pypi-build-backend',
        severity: 'medium',
        category: 'execution',
        title: 'Source distribution ships setup.py (arbitrary code at build/install)',
        detail: 'pip executes setup.py / the PEP 517 build backend when no wheel is available. Python has no equivalent of npm v12 allowScripts.',
        file: setupPy.path,
      });
      if (profile === 'none') profile = 'pypi-site';
    }
    for (const f of files) {
      if (/\.(whl|tar\.gz|zip)$/.test(f.path) && f.size > 0) skipped.push(`${f.path} (nested archive not unpacked)`);
    }
  }

  const fingerprint = createHash('sha256')
    .update(files.map((f) => `${f.path}:${f.sha256}`).join('\n'))
    .digest('hex');

  // De-duplicate findings and sort by severity
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 } as const;
  const unique = [...new Map(findings.map((f) => [f.id, f])).values()].sort((a, b) => order[a.severity] - order[b.severity]);

  return {
    ecosystem,
    profile,
    hooks,
    hasInstallHook: hooks.length > 0,
    files: files.map((f) => ({ path: f.path, size: f.size, sha256: f.sha256 })),
    fileCount: files.length,
    totalBytes: files.reduce((a, f) => a + f.size, 0),
    fingerprint,
    findings: unique,
    skipped: skipped.slice(0, 200),
    pthFiles,
  };
}

/** Canonical npm lifecycle script used for detonation (hooks run in npm's order). */
export function buildDetonationScript(staticReport: StaticReport): string | null {
  if (!staticReport.hasInstallHook) return null;
  if (staticReport.profile === 'pypi-site') {
    return staticReport.hooks[0].command;
  }
  const parts: string[] = [];
  for (const h of staticReport.hooks) {
    if (h.source === 'pypi-pth' || h.source === 'pypi-build') continue;
    const cmd = h.command;
    if (h.source === 'implicit-node-gyp') {
      parts.push(`if command -v node-gyp >/dev/null 2>&1; then timeout -k 1 ${'$'}{ASSAY_HOOK_TIMEOUT:-15}s node-gyp rebuild; fi`);
      continue;
    }
    parts.push(`export npm_lifecycle_event=${shQuote(h.event)}; export npm_lifecycle_script=${shQuote(cmd)}; bash -c ${shQuote(cmd)}`);
  }
  return parts.join('; ');
}

function shQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}
