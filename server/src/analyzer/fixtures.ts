import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Ecosystem } from '../types.js';

const HERE = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(HERE, '..', '..', '..');

export interface FixtureMeta {
  id: string;
  package: string;
  version: string;
  ecosystem: Ecosystem;
  label: 'benign' | 'malicious';
  expected: 'allow' | 'review' | 'block';
  category: string;
  description: string;
  compareId?: string;
  techniques?: string[];
}

export interface FixtureManifest {
  description: string;
  fixtures: FixtureMeta[];
}

export function loadManifest(repoRoot = REPO_ROOT): FixtureManifest {
  const p = join(repoRoot, 'fixtures', 'manifest.json');
  const json = JSON.parse(readFileSync(p, 'utf8')) as FixtureManifest;
  if (!json || !Array.isArray(json.fixtures)) throw new Error('fixtures/manifest.json is malformed');
  return json;
}

export function loadFixture(repoRoot: string, id: string): { meta: FixtureMeta; dir: string } {
  const manifest = loadManifest(repoRoot);
  const meta = manifest.fixtures.find((f) => f.id === id);
  if (!meta) throw new Error(`Unknown fixture: ${id}`);
  const dir = resolve(repoRoot, 'fixtures', 'packages', id);
  if (!dir.startsWith(resolve(repoRoot, 'fixtures', 'packages') + '/')) throw new Error('Fixture path escaped fixture root');
  if (!existsSync(join(dir, 'package.json')) && !existsSync(join(dir, 'site-packages'))) {
    throw new Error(`Fixture files missing for ${id}`);
  }
  return { meta, dir };
}
