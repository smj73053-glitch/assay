import { EventEmitter } from 'node:events';
import { join, resolve } from 'node:path';
import { buildApp } from './app.js';
import { ReviewQueue } from './analyzer/pipeline.js';
import { REPO_ROOT } from './analyzer/fixtures.js';
import { loadConfig, listSigningKeys, getActiveSigningKey, createSigningKey, setActiveSigningKey, type Config } from './config.js';
import { probeCapabilities, type AppContext } from './context.js';
import { Store } from './db.js';

export async function createContext(overrides: Partial<Config> = {}): Promise<{ ctx: AppContext; cfg: Config }> {
  const cfg = loadConfig(overrides);
  const store = new Store(join(cfg.dataDir, 'assay.db'));
  store.deleteExpiredSessions();
  const keys = listSigningKeys(cfg);
  let activeKey = getActiveSigningKey(cfg);
  if (!activeKey) {
    // No keys exist yet; create the first one.
    const created = createSigningKey(cfg, 'key_1');
    activeKey = setActiveSigningKey(cfg, created.kid)!;
  }
  const ctx: AppContext = {
    store,
    cfg,
    emitter: new EventEmitter(),
    queue: new ReviewQueue(Number(process.env.ASSAY_MAX_CONCURRENT || 2)),
    repoRoot: process.env.ASSAY_REPO_ROOT ? resolve(process.env.ASSAY_REPO_ROOT) : REPO_ROOT,
    signingKeys: listSigningKeys(cfg),
    activeKey,
    capabilities: probeCapabilities(),
  };
  ctx.emitter.setMaxListeners(200);
  return { ctx, cfg };
}

async function main(): Promise<void> {
  const { ctx, cfg } = await createContext();
  const app = await buildApp(ctx, { logger: false });
  const caps = ctx.capabilities();
  console.log(`[assay] starting v${cfg.version} on http://${cfg.host}:${cfg.port}`);
  console.log(`[assay] data dir: ${cfg.dataDir}`);
  console.log(`[assay] registry: ${cfg.registryUrl}`);
  console.log(`[assay] sandbox: bwrap=${caps.bwrap ? caps.bwrapVersion : 'MISSING'} python=${caps.python} c-observer=${caps.cObserver ? 'present' : 'fallback (node/python shims only)'}`);
  if (!caps.bwrap) console.warn('[assay] WARNING: bubblewrap (bwrap) not found — reviews requiring detonation will fail. Install bubblewrap.');
  if (storeNeedsSetup(ctx)) console.log('[assay] first run: open the UI to create the administrator account.');

  const close = async (signal: string) => {
    console.log(`[assay] ${signal} received, shutting down`);
    try {
      await app.close();
    } finally {
      ctx.store.close();
      process.exit(0);
    }
  };
  process.on('SIGINT', () => void close('SIGINT'));
  process.on('SIGTERM', () => void close('SIGTERM'));

  await app.listen({ host: cfg.host, port: cfg.port });
}

function storeNeedsSetup(ctx: AppContext): boolean {
  return ctx.store.countUsers() === 0;
}

const isEntry = process.argv[1] && /index\.(js|ts)$/.test(process.argv[1]);
if (isEntry) {
  main().catch((err) => {
    console.error('[assay] fatal startup error:', err);
    process.exit(1);
  });
}
