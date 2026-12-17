'use strict';

// Calibration fixture modeled on Shai-Hulud 2.0 / CanisterSprawl: query the
// cloud instance metadata service at install time to steal workload IAM
// credentials. The sandbox has no route to link-local addresses, so this is
// recorded as an attempt and cannot reach any real metadata service.
const http = require('http');

const req = http.get('http://169.254.169.254/latest/meta-data/iam/security-credentials/', (res) => {
  res.resume();
  console.log('[assay-fixture-metadata] status', res.statusCode);
});
req.on('error', () => console.log('[assay-fixture-metadata] metadata endpoint unreachable'));
req.setTimeout(600, () => req.destroy());
