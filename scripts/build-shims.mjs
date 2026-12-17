#!/usr/bin/env node
/**
 * Copies runtime shims to dist/shims and compiles the LD_PRELOAD observer.
 * Requires gcc (present on Fedora/RHEL/Debian build images). If gcc is missing
 * the C observer is skipped and the server falls back to language-level shims.
 */
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const src = join(root, 'server/src/analyzer/shims');
const out = join(root, 'dist/shims');
mkdirSync(out, { recursive: true });
for (const f of ['node-shim.cjs', 'sitecustomize.py', 'observer.py', 'assay_shim.c']) {
  cpSync(join(src, f), join(out, f));
}
const so = join(out, 'libassay.so');
if (existsSync(so) && statSync(so).mtimeMs > statSync(join(src, 'assay_shim.c')).mtimeMs) {
  console.log('[shims] libassay.so up to date');
} else {
  try {
    execFileSync('gcc', ['-shared', '-fPIC', '-O2', '-Wall', '-o', so, join(src, 'assay_shim.c'), '-ldl'], { stdio: 'inherit' });
    console.log('[shims] compiled libassay.so');
  } catch (err) {
    console.warn('[shims] gcc unavailable or failed; C observer disabled:', err.message);
  }
}
