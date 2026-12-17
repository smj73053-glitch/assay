'use strict';
/*
 * Assay Node.js runtime observer.
 * Preloaded with NODE_OPTIONS=--require. Records process, filesystem, network and
 * secret-env reads to the sandbox event log. It must never change program behavior.
 */
const fs = require('fs');
const path = require('path');
const cp = require('child_process');
const net = require('net');
const dns = require('dns');
const http = require('http');
const https = require('https');
const tls = require('tls');

const LOG = process.env.ASSAY_EVENT_LOG || '';
const HOME = process.env.HOME || '/home/assay';
const SECRET_KEY_RE = /(TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|API_KEY|APIKEY|PRIVATE_KEY|AWS_|GCP_|AZURE_|GITHUB_|NPM_|OPENAI_|ANTHROPIC_|STRIPE_|DOCKER_|KUBE_|DATABASE_URL|SSH_)/i;
// npm injects many non-secret npm_* variables into lifecycle scripts; never treat those as secrets.
const BENIGN_NPM_KEY_RE = /^(npm_config_|npm_package_|npm_lifecycle_|npm_execpath|npm_node_execpath|npm_command)/i;
function isSecretEnvKey(prop) {
  return SECRET_KEY_RE.test(prop) && !BENIGN_NPM_KEY_RE.test(prop);
}
// child_process copies the whole environment into spawned children. That
// inheritance is not the package explicitly reading a secret, so ignore reads
// whose immediate caller is Node's spawn argument normalizer.
function fromChildProcessEnvCopy() {
  try {
    const st = new Error().stack || '';
    return st.includes('node:child_process') || st.includes('internal/child_process');
  } catch (_) {
    return false;
  }
}
const SENSITIVE_PATH_RE = /(\.npmrc|\.aws|\.ssh|\.git-credentials|\.netrc|\.docker|\.kube|\.config\/gcloud|\.config\/gh|\.bashrc|\.bash_profile|\.profile|\.zshrc|\.pypirc|\.env$|id_rsa|id_ed25519|credentials\.json|application_default_credentials)/i;

let logFd = null;
function writeLog(obj) {
  if (!LOG) return;
  try {
    obj.src = 'node';
    obj.ts = Date.now();
    const line = JSON.stringify(obj) + '\n';
    if (logFd === null) logFd = fs.openSync(LOG, 'a', 0o600);
    fs.writeSync(logFd, line);
  } catch (_) { /* never break the observed program */ }
}
function safeStr(v, max) {
  try {
    let s = typeof v === 'string' ? v : String(v);
    if (s.length > (max || 400)) s = s.slice(0, max || 400) + '…';
    return s;
  } catch (_) { return '[unprintable]'; }
}
function interestingPath(p) {
  try {
    const s = String(p);
    if (s.startsWith('/pkg') || s.startsWith('/tmp') || s.startsWith('/usr') || s.startsWith('/opt/assay')) {
      // writes are still logged separately; reads in these trees are noise
      return false;
    }
    const abs = path.isAbsolute(s) ? s : path.resolve(process.cwd(), s);
    return abs.startsWith(HOME) || SENSITIVE_PATH_RE.test(abs);
  } catch (_) { return false; }
}

writeLog({ t: 'shim.loaded', argv: process.argv.slice(0, 6), cwd: process.cwd() });

// ---- process.env read observation (secret-looking keys only) ----
try {
  const realEnv = process.env;
  process.env = new Proxy(realEnv, {
    get(target, prop, receiver) {
      if (typeof prop === 'string' && isSecretEnvKey(prop) && !fromChildProcessEnvCopy()) {
        writeLog({ t: 'env.read', key: prop });
      }
      return Reflect.get(target, prop, receiver);
    },
    has(target, prop) {
      if (typeof prop === 'string' && isSecretEnvKey(prop) && !fromChildProcessEnvCopy()) {
        writeLog({ t: 'env.has', key: prop });
      }
      return Reflect.has(target, prop);
    },
  });
} catch (_) { /* proxy not supported: static + canary evidence still applies */ }

// ---- child_process ----
function logSpawn(cmd, args) {
  writeLog({
    t: 'spawn',
    cmd: safeStr(cmd, 200),
    args: Array.isArray(args) ? args.slice(0, 12).map((a) => safeStr(a, 200)) : [],
  });
}
const origSpawn = cp.spawn;
cp.spawn = function (cmd, args, opts) {
  if (Array.isArray(args)) logSpawn(cmd, args); else if (args && typeof args === 'object') logSpawn(cmd, args.args || []);
  return origSpawn.apply(this, arguments);
};
const origSpawnSync = cp.spawnSync;
cp.spawnSync = function (cmd, args, opts) {
  if (Array.isArray(args)) logSpawn(cmd, args); else if (args && typeof args === 'object') logSpawn(cmd, args.args || []);
  return origSpawnSync.apply(this, arguments);
};
for (const name of ['execFile', 'execFileSync', 'fork']) {
  const orig = cp[name];
  if (typeof orig === 'function') {
    cp[name] = function (cmd, args) {
      if (Array.isArray(args)) logSpawn(cmd, args); else logSpawn(cmd, []);
      return orig.apply(this, arguments);
    };
  }
}
for (const name of ['exec', 'execSync']) {
  const orig = cp[name];
  if (typeof orig === 'function') {
    cp[name] = function (cmd) {
      logSpawn('sh', ['-c', safeStr(cmd, 400)]);
      return orig.apply(this, arguments);
    };
  }
}

// ---- fs reads / writes ----
function logRead(p) {
  if (interestingPath(p)) writeLog({ t: 'fs.read', path: safeStr(p, 300) });
}
function logWrite(p, via) {
  try {
    const s = String(p);
    if (s === LOG) return;
    const abs = path.isAbsolute(s) ? s : path.resolve(process.cwd(), s);
    writeLog({ t: 'fs.write', path: safeStr(abs, 300), via });
  } catch (_) {}
}
function wrapRead(obj, name, pathIdx) {
  const orig = obj[name];
  if (typeof orig !== 'function') return;
  obj[name] = function () {
    try { logRead(arguments[pathIdx]); } catch (_) {}
    return orig.apply(this, arguments);
  };
}
function wrapWrite(obj, name, pathIdx) {
  const orig = obj[name];
  if (typeof orig !== 'function') return;
  obj[name] = function () {
    try { logWrite(arguments[pathIdx], 'fs.' + name); } catch (_) {}
    return orig.apply(this, arguments);
  };
}
for (const n of ['readFile', 'readFileSync', 'createReadStream', 'open', 'openSync', 'accessSync', 'statSync', 'lstatSync', 'readdirSync', 'copyFileSync', 'renameSync', 'cpSync']) {
  wrapRead(fs, n, 0);
}
for (const n of ['writeFile', 'writeFileSync', 'appendFile', 'appendFileSync', 'createWriteStream', 'renameSync', 'copyFileSync', 'cpSync', 'chmodSync', 'symlinkSync', 'linkSync']) {
  wrapWrite(fs, n, n === 'renameSync' || n === 'copyFileSync' || n === 'symlinkSync' || n === 'linkSync' ? 1 : 0);
}
try {
  if (fs.promises) {
    for (const n of ['readFile', 'open', 'stat', 'access']) wrapRead(fs.promises, n, 0);
    for (const n of ['writeFile', 'appendFile', 'rename', 'copyFile', 'cp', 'chmod', 'symlink', 'link']) wrapWrite(fs.promises, n, n === 'rename' || n === 'copyFile' || n === 'cp' || n === 'symlink' || n === 'link' ? 1 : 0);
  }
} catch (_) {}

// ---- network ----
const origSocketConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  try {
    let host, port;
    const a0 = args[0];
    if (a0 && typeof a0 === 'object') {
      if (a0.path) host = 'unix:' + safeStr(a0.path, 120);
      else { host = a0.host || 'localhost'; port = a0.port; }
      if (Array.isArray(a0)) { /* normalized handled below */ }
    } else if (typeof a0 === 'number' || (typeof a0 === 'string' && /^\d+$/.test(a0))) {
      port = Number(a0); host = typeof args[1] === 'string' ? args[1] : 'localhost';
    }
    if (host) writeLog({ t: 'connect', host: safeStr(host, 200), port: port || null });
  } catch (_) {}
  return origSocketConnect.apply(this, args);
};
const origTlsConnect = tls.connect;
tls.connect = function (...args) {
  try {
    const a0 = args[0];
    if (a0 && typeof a0 === 'object') writeLog({ t: 'tls.connect', host: safeStr(a0.host || a0.servername || 'localhost', 200), port: a0.port || 443, servername: a0.servername ? safeStr(a0.servername, 200) : null });
    else if (typeof a0 === 'number') writeLog({ t: 'tls.connect', host: safeStr(args[1] || 'localhost', 200), port: a0 });
  } catch (_) {}
  return origTlsConnect.apply(this, args);
};
for (const n of ['lookup', 'resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCname', 'resolveTxt', 'resolveSrv']) {
  const orig = dns[n];
  if (typeof orig === 'function') {
    dns[n] = function (host) {
      try { writeLog({ t: 'dns', host: safeStr(host, 200), via: 'dns.' + n }); } catch (_) {}
      return orig.apply(this, arguments);
    };
  }
}
try {
  if (dns.promises) {
    for (const n of ['lookup', 'resolve', 'resolve4', 'resolve6']) {
      const orig = dns.promises[n];
      if (typeof orig === 'function') {
        dns.promises[n] = function (host) {
          try { writeLog({ t: 'dns', host: safeStr(host, 200), via: 'dns.promises.' + n }); } catch (_) {}
          return orig.apply(this, arguments);
        };
      }
    }
  }
} catch (_) {}
function wrapRequest(mod, label) {
  const orig = mod.request;
  mod.request = function (urlOrOpts, ...rest) {
    try {
      let host = '', p = '', method = 'GET';
      if (typeof urlOrOpts === 'string' || urlOrOpts instanceof URL) {
        const u = new URL(String(urlOrOpts));
        host = u.hostname; p = u.pathname + u.search; method = (rest[0] && rest[0].method) || 'GET';
      } else if (urlOrOpts && typeof urlOrOpts === 'object') {
        host = urlOrOpts.hostname || urlOrOpts.host || '';
        p = urlOrOpts.path || '';
        method = urlOrOpts.method || 'GET';
      }
      writeLog({ t: 'http.request', host: safeStr(host, 200), path: safeStr(p, 300), method: safeStr(method, 12), via: label });
    } catch (_) {}
    return orig.apply(this, arguments);
  };
}
wrapRequest(http, 'http');
wrapRequest(https, 'https');
if (typeof globalThis.fetch === 'function') {
  const origFetch = globalThis.fetch;
  globalThis.fetch = function (input, init) {
    try {
      const u = typeof input === 'string' ? input : (input && input.url) || String(input);
      const method = (init && init.method) || (input && input.method) || 'GET';
      writeLog({ t: 'http.request', host: safeStr(u, 300), path: '', method: safeStr(method, 12), via: 'fetch' });
    } catch (_) {}
    return origFetch.apply(this, arguments);
  };
}

process.on('exit', (code) => { writeLog({ t: 'shim.exit', code: code === undefined ? null : code }); });
