import './test-env.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import express from 'express';
import { createApiRouter } from '../server/app.ts';
import { setSupabaseClientsForTest } from '../server/db/supabaseAdmin.ts';
import { RateLimiter } from '../server/rateLimit.ts';
import { securityHeaders } from '../server/security.ts';
import { FakeSupabase } from './fake-supabase.ts';

const TOKEN = process.env.CYBERORBIT_API_TOKEN!;
const auth = { Authorization: `Bearer ${TOKEN}` };

/** A fresh server. Each test uses its own visitor address, because wrong tokens are counted per address. */
async function withServer(visitor: string, run: (call: (path: string, init?: RequestInit) => Promise<Response>, router: express.Router) => Promise<void>) {
  setSupabaseClientsForTest(new FakeSupabase().client);
  const app = express();
  app.set('trust proxy', true);
  app.use(securityHeaders(true));
  const router = createApiRouter();
  app.use('/api', router);
  const server = http.createServer(app);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}/api`;
  try {
    await run((path, init = {}) => fetch(base + path, { ...init, headers: { 'X-Forwarded-For': visitor, ...(init.headers as object) } }), router);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
}

const tests: Record<string, () => Promise<void>> = {
  'every route except the health check needs the token': () =>
    withServer('203.0.113.1', async (call, router) => {
      const routes = (router as any).stack.filter((l: any) => l.route).flatMap((l: any) => Object.keys(l.route.methods).map((m) => [m.toUpperCase(), l.route.path]));
      assert.ok(routes.length > 20, `${routes.length} routes found`);
      for (const [method, path] of routes) {
        if (path === '/health') continue;
        const res = await call(path.replace(':id', 'x'), { method });
        assert.equal(res.status, 401, `${method} ${path}`);
        assert.deepEqual(Object.keys(await res.json()).sort(), ['code', 'error'], `${method} ${path} gives nothing away`);
      }
      assert.equal((await call('/unknown')).status, 401);
    }),

  'health check is open and says nothing about the sensor': () =>
    withServer('203.0.113.2', async (call) => {
      const res = await call('/health');
      assert.equal(res.status, 200);
      const body = await res.json();
      assert.deepEqual(Object.keys(body).sort(), ['database', 'service', 'status', 'timestamp']);
      assert.equal(body.database, 'connected');
    }),

  'reads work with the token': () =>
    withServer('203.0.113.3', async (call) => {
      for (const path of ['/telemetry/live', '/anomalies', '/flows', '/attack-chains', '/suricata/status', '/suricata/events', '/threat-intel/status', '/system/status']) {
        const res = await call(path, { headers: auth });
        assert.notEqual(res.status, 401, path);
        assert.equal(res.headers.get('cache-control'), 'no-store', path);
      }
    }),

  'wrong tokens are slowed down, a missing one is not counted': () =>
    withServer('203.0.113.4', async (call) => {
      for (let i = 0; i < 40; i += 1) assert.equal((await call('/flows')).status, 401);
      for (let i = 0; i < 20; i += 1) assert.equal((await call('/flows', { headers: { Authorization: `Bearer wrong-${i}` } })).status, 401);
      const blocked = await call('/flows', { headers: auth });
      assert.equal(blocked.status, 429, 'even a right guess is refused now');
      assert.ok(Number(blocked.headers.get('retry-after')) > 0);
      assert.equal((await call('/flows', { headers: { ...auth, 'X-Forwarded-For': '203.0.113.5' } })).status, 200, 'other visitors are not affected');
    }),

  'too many requests are refused, costly ones sooner': () =>
    withServer('203.0.113.6', async (call) => {
      for (let i = 0; i < 20; i += 1) assert.equal((await call('/copilot', { method: 'POST', headers: auth })).status, 200);
      assert.equal((await call('/copilot', { method: 'POST', headers: auth })).status, 429);
      assert.equal((await call('/flows', { headers: auth })).status, 200, 'the dashboard still works');
      let last = 200;
      for (let i = 0; i < 300 && last !== 429; i += 1) last = (await call('/health')).status;
      assert.equal(last, 429);
    }),

  'limits end with their time window': async () => {
    const limiter = new RateLimiter(2, 1000);
    assert.deepEqual([limiter.hit('a', 0), limiter.hit('a', 1), limiter.hit('a', 2), limiter.hit('b', 2)], [true, true, false, true]);
    assert.deepEqual([limiter.waitSeconds('a', 500), limiter.waitSeconds('a', 1000), limiter.hit('a', 1000)], [1, 0, true]);
  },

  'body is only read with the token, and broken ones get a short answer': () =>
    withServer('203.0.113.7', async (call) => {
      const send = (body: string, headers = {}) => call('/suricata/eve', { method: 'POST', body, headers: { 'Content-Type': 'application/json', ...headers } });
      assert.equal((await send('{broken')).status, 401);
      const broken = await send('{broken', auth);
      assert.equal(broken.status, 400);
      assert.deepEqual(await broken.json(), { error: 'The request could not be read.' });
      assert.equal((await send(JSON.stringify({ eveJsonLines: 'x'.repeat(6_000_000) }), auth)).status, 413);
    }),

  'browser protections are set': () =>
    withServer('203.0.113.8', async (call) => {
      const { headers } = await call('/health');
      assert.equal(headers.get('x-frame-options'), 'DENY');
      assert.equal(headers.get('x-content-type-options'), 'nosniff');
      assert.match(headers.get('content-security-policy')!, /default-src 'self'.*frame-ancestors 'none'/);
    }),

  'browser code has no database access': async () => {
    const files = fs.readdirSync('src', { recursive: true, encoding: 'utf8' }).filter((f) => /\.tsx?$/.test(f));
    assert.ok(files.length > 20);
    for (const f of files) assert.doesNotMatch(fs.readFileSync(`src/${f}`, 'utf8'), /supabase-js|VITE_SUPABASE|SERVICE_ROLE/, f);
  },
};

let failed = 0;
for (const [name, run] of Object.entries(tests)) {
  try {
    await run();
    console.log(`PASS: ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`FAIL: ${name}\n`, err);
  }
}
process.exitCode = failed ? 1 : 0;
