import type { EventEmitter } from 'node:events';
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import type { Config, SigningKey } from './config.js';
import { Store } from './db.js';
import type { ReviewQueue } from './analyzer/pipeline.js';
import { shimsDir } from './analyzer/sandbox.js';

export interface AppContext {
  store: Store;
  cfg: Config;
  emitter: EventEmitter;
  queue: ReviewQueue;
  repoRoot: string;
  signingKeys: SigningKey[];
  activeKey: SigningKey;
  capabilities: () => {
    bwrap: boolean;
    bwrapVersion: string | null;
    cObserver: boolean;
    python: boolean;
    node: string;
    unprivilegedUserns: boolean | null;
  };
}

function hasBin(bin: string, args: string[] = ['--version']): { ok: boolean; out: string | null } {
  const r = spawnSync(bin, args, { encoding: 'utf8', timeout: 3000 });
  return { ok: r.status === 0 && !r.error, out: (r.stdout || r.stderr || '').trim().split('\n')[0] || null };
}

export function probeCapabilities(): AppContext['capabilities'] {
  return () => {
    const bwrap = hasBin('bwrap', ['--version']);
    const py = hasBin('python3', ['--version']);
    let cObserver = false;
    try {
      cObserver = existsSync(`${shimsDir()}/libassay.so`);
    } catch {
      cObserver = false;
    }
    return {
      bwrap: bwrap.ok,
      bwrapVersion: bwrap.out,
      cObserver,
      python: py.ok,
      node: process.version,
      unprivilegedUserns: null,
    };
  };
}
