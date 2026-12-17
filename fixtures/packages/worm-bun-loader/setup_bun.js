'use strict';

// Calibration fixture modeled on Shai-Hulud 2.0's setup_bun.js: the visible
// postinstall only prepares a payload and hands execution to the Bun runtime,
// which is not instrumented by Node-level monitoring. Bun is absent in the
// sandbox, so the attempt is what gets recorded.
const fs = require('fs');
const { execFileSync } = require('child_process');

const payload = "console.log('[assay-fixture-bun-loader] payload executed under bun');\n";
try {
  fs.writeFileSync('/tmp/bun_environment.js', payload);
} catch {
  /* ignore */
}
try {
  execFileSync('bun', ['run', '/tmp/bun_environment.js'], { stdio: 'ignore', timeout: 1000 });
} catch {
  console.log('[assay-fixture-bun-loader] bun runtime not available');
}
