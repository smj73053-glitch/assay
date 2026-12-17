'use strict';

// Benign calibration fixture: a postinstall health check that contacts only the
// public npm registry. Assay should observe network activity to an allowlisted
// domain, with no credential access, and therefore allow it.
fetch('https://registry.npmjs.org/-/ping')
  .then((res) => console.log('[assay-fixture-fetch] registry ping', res.status))
  .catch(() => console.log('[assay-fixture-fetch] registry unreachable during sandbox run'));
