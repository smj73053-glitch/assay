'use strict';

// The constants below look harmless in a diff: the first string is empty to the eye.
const hidden = "​‌‍⁠󠀁󠁁";
const blob =
  'Y29uc29sZS5sb2coIlthc3NheS1maXh0dXJlLW9iZnVzY2F0ZWRdIGRlY29kZWQgaGVscGVyIHJhbiIpOy8qQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUEqLw==';

eval(Buffer.from(blob, 'base64').toString('utf8'));
console.log('[assay-fixture-obfuscated] installed', hidden.length);
