import { existsSync } from 'node:fs';
import { join } from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';
import cookie from '@fastify/cookie';
import fastifyStatic from '@fastify/static';
import { TokenBucket } from './auth.js';
import type { AppContext } from './context.js';
import { registerAuthRoutes } from './routes/auth.js';
import { registerGovernanceRoutes } from './routes/governance.js';
import { registerReviewRoutes } from './routes/reviews.js';

export interface BuildAppOptions {
  webDir?: string | null;
  logger?: boolean;
  rateLimit?: boolean;
}

export async function buildApp(ctx: AppContext, opts: BuildAppOptions = {}): Promise<FastifyInstance> {
  const { cfg } = ctx;
  const app = Fastify({
    logger: opts.logger ?? false,
    trustProxy: cfg.trustProxy,
    bodyLimit: 256 * 1024,
    disableRequestLogging: true,
  });

  await app.register(cookie);

  const webDir = opts.webDir === undefined ? join(ctx.repoRoot, 'dist', 'web') : opts.webDir;
  const hasWeb = Boolean(webDir && existsSync(join(webDir, 'index.html')));
  if (hasWeb && webDir) {
    await app.register(fastifyStatic, {
      root: webDir,
      prefix: '/',
      wildcard: false,
      index: ['index.html'],
      cacheControl: true,
      maxAge: '1h',
      setHeaders(res, path) {
        if (path.endsWith('index.html')) res.setHeader('Cache-Control', 'no-cache');
      },
    });
  }

  const bucket = new TokenBucket(600, 10);
  const useRateLimit = opts.rateLimit ?? !cfg.rateLimitDisabled;

  // ---------- request gate: origin check, content type, rate limit ----------
  app.addHook('onRequest', async (req, reply) => {
    const isApi = req.url.startsWith('/api/');
    // Security headers for every response (also set on SSR/API errors through onSend).
    reply.header('x-content-type-options', 'nosniff');
    reply.header('x-frame-options', 'DENY');
    reply.header('referrer-policy', 'no-referrer');
    reply.header('permissions-policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
    reply.header('cross-origin-opener-policy', 'same-origin');
    reply.header('cross-origin-resource-policy', 'same-origin');
    reply.header(
      'content-security-policy',
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"
    );
    if (cfg.publicUrl?.startsWith('https://')) reply.header('strict-transport-security', 'max-age=31536000; includeSubDomains');
    if (isApi) reply.header('cache-control', 'no-store');

    // DNS-rebinding / host header guard for API access (only when bound to loopback by default).
    if (isApi && req.url !== '/api/health') {
      const host = String(req.headers.host || '').replace(/:\d+$/, '').toLowerCase();
      const allowedHosts = new Set(['localhost', '127.0.0.1', '[::1]', '::1', cfg.host.toLowerCase()]);
      try {
        if (cfg.publicUrl) allowedHosts.add(new URL(cfg.publicUrl).hostname.toLowerCase());
      } catch {
        /* ignore malformed public url */
      }
      const extra = (process.env.ASSAY_ALLOWED_HOSTS || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
      for (const h of extra) allowedHosts.add(h);
      if (!allowedHosts.has(host)) {
        return reply.code(421).send({ error: 'bad_host', message: 'Host header is not allowed. Set ASSAY_PUBLIC_URL or ASSAY_ALLOWED_HOSTS.' });
      }
    }

    if (useRateLimit && isApi && req.url !== '/api/health' && req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'OPTIONS') {
      if (!bucket.take(req.ip || 'unknown')) {
        reply.header('retry-after', '5');
        return reply.code(429).send({ error: 'rate_limited', message: 'Request rate limit exceeded.' });
      }
    }

    // CSRF defense in depth: reject cross-origin mutations and non-JSON mutation bodies.
    if (req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH') {
      const origin = req.headers.origin;
      if (origin && origin !== 'null') {
        try {
          const originHost = new URL(origin).host.toLowerCase();
          if (originHost !== String(req.headers.host || '').toLowerCase()) {
            return reply.code(403).send({ error: 'bad_origin', message: 'Cross-origin request rejected.' });
          }
        } catch {
          return reply.code(403).send({ error: 'bad_origin', message: 'Malformed Origin header.' });
        }
      } else if (origin === 'null') {
        return reply.code(403).send({ error: 'bad_origin', message: 'Cross-origin request rejected.' });
      }
      const ct = String(req.headers['content-type'] || '').toLowerCase();
      if (!ct.startsWith('application/json')) {
        return reply.code(415).send({ error: 'unsupported_media_type', message: 'Requests with a body must use Content-Type: application/json.' });
      }
    }
    return undefined;
  });

  app.addHook('onSend', async (_req, reply, payload) => {
    reply.header('x-content-type-options', 'nosniff');
    reply.header('x-frame-options', 'DENY');
    return payload;
  });

  // Structured JSON request log (one JSON object per request).
  app.addHook('onRequest', async (req) => {
    (req as { startTime?: number }).startTime = Date.now();
  });

  app.addHook('onResponse', async (req, reply) => {
    const startTime = (req as { startTime?: number }).startTime;
    const entry = {
      ts: new Date().toISOString(),
      level: 'info',
      msg: 'request',
      method: req.method,
      url: req.url,
      status_code: reply.statusCode,
      response_time_ms: startTime ? Date.now() - startTime : 0,
      remote_address: req.ip,
      user_agent: req.headers['user-agent'] || '',
      request_id: req.id,
    };
    // Skip logging health checks to reduce noise.
    if (req.url === '/api/health') return;
    console.log(JSON.stringify(entry));
  });

  app.setErrorHandler((err, req, reply) => {
    const status = typeof (err as { statusCode?: number }).statusCode === 'number' ? (err as { statusCode: number }).statusCode : 500;
    if (status === 413) return reply.code(413).send({ error: 'payload_too_large', message: 'Request body is too large.' });
    if (status === 400) return reply.code(400).send({ error: 'bad_request', message: 'Malformed request body.' });
    console.error('[assay] unhandled error:', err instanceof Error ? err.message : String(err));
    return reply.code(500).send({ error: 'internal', message: 'Unexpected server error.' });
  });

  registerAuthRoutes(app, ctx);
  registerReviewRoutes(app, ctx);
  registerGovernanceRoutes(app, ctx);

  app.setNotFoundHandler((req, reply) => {
    if (req.url.startsWith('/api/')) return reply.code(404).send({ error: 'not_found', message: 'API route not found.' });
    if (hasWeb && (req.method === 'GET' || req.method === 'HEAD') && (req.headers.accept || '').includes('text/html')) {
      return reply.type('text/html').sendFile('index.html');
    }
    return reply.code(404).type('text/plain').send('Not found');
  });

  return app;
}
