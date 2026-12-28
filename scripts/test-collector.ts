import './test-env.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import vercelApp from '../api/index.ts';
import { setSupabaseClientsForTest } from '../server/db/supabaseAdmin.ts';
import {
  parseSuricataEveInput,
  pollConfiguredSuricataEveFile,
  resetSuricataWatcherStateForTest,
} from '../server/engines/suricataIngestor.ts';
import { getLiveTelemetry } from '../server/engines/telemetry.ts';
import { resolveBindHost } from '../server/security.ts';
import { FakeSupabase } from './fake-supabase.ts';

const now = () => new Date().toISOString();
const flow = (id: number, extra = {}) => ({
  timestamp: now(), event_type: 'flow', flow_id: id, src_ip: '172.22.0.3', src_port: 40000, dest_ip: '1.1.1.10',
  dest_port: 443, proto: 'TCP', flow: { bytes_toserver: 100, bytes_toclient: 200, pkts_toserver: 1, pkts_toclient: 2, state: 'closed' }, ...extra,
});
const alert = (id: number) => ({
  timestamp: now(), event_type: 'alert', flow_id: id, src_ip: '172.22.0.3', dest_ip: '1.1.1.10', dest_port: 80, proto: 'TCP',
  alert: { signature_id: 2100498, signature: 'GPL ATTACK_RESPONSE id check returned root', category: 'Potentially Bad Traffic', severity: 2, action: 'allowed' },
});
const lines = (...events: object[]) => events.map((e) => JSON.stringify(e) + '\n').join('');

async function withLog(run: (file: string, db: FakeSupabase, poll: () => ReturnType<typeof pollConfiguredSuricataEveFile>) => Promise<void>) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cyberorbit-collector-'));
  const file = path.join(dir, 'eve.json');
  const db = new FakeSupabase();
  setSupabaseClientsForTest(db.client);
  resetSuricataWatcherStateForTest();
  await fs.writeFile(file, '');
  const poll = () => pollConfiguredSuricataEveFile({ evePath: file, initialPosition: 'end' });
  try {
    await poll();
    await run(file, db, poll);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
    resetSuricataWatcherStateForTest();
  }
}

const tests: Record<string, () => Promise<void>> = {
  'failed database write is retried, not lost': () =>
    withLog(async (file, db, poll) => {
      await fs.appendFile(file, lines(flow(1), alert(2)));
      db.failure = (table, op) => (table === 'anomalies' && op === 'upsert' ? { code: '', message: 'fetch failed' } : null);
      const failed = await poll();
      assert.equal(failed.status.status, 'degraded');
      assert.equal(failed.status.bytesOffset, 0);
      assert.equal(failed.status.eventsIngested, 0);
      db.failure = null;
      const retried = await poll();
      assert.equal(retried.status.status, 'healthy');
      assert.equal(retried.status.eventsIngested, 2);
      assert.equal(db.rows('suricata_events').length, 2);
      assert.equal(db.rows('anomalies').length, 1);
      assert.equal(db.rows('incidents').length, 1);
    }),

  'one bad row is skipped without blocking the rest': () =>
    withLog(async (file, db, poll) => {
      await fs.appendFile(file, lines(flow(1), flow(666), flow(3)));
      db.failure = (table, op, rows) =>
        table === 'suricata_events' && op === 'upsert' && rows.some((r) => r.flow_id === '666')
          ? { code: '22P05', message: 'unsupported Unicode escape sequence' }
          : null;
      const result = await poll();
      assert.equal(db.rows('suricata_events').length, 2);
      assert.equal(result.status.processingFailures, 1);
      assert.equal(result.status.bytesOffset, (await fs.stat(file)).size);
    }),

  'null and broken characters are marked, so the evidence is saved': () =>
    withLog(async (file, db, poll) => {
      // Refuses what the real database refuses.
      db.failure = (_table, op, rows) =>
        op === 'upsert' && /\\u0000|\\ud[89a-f]/.test(JSON.stringify(rows).replaceAll('\\\\', '')) ? { code: '22P05', message: 'unsupported Unicode escape sequence' } : null;
      const hidden = { ...alert(1), payload_printable: 'id=1\0 UNION SELECT', http: { hostname: 'a\0b.example', url: '/\ud800x', 'k\0': ['\0'] } };
      hidden.alert = { ...hidden.alert, signature: 'Test\0rule' };
      const clean = { ...alert(2), payload_printable: 'emoji 😀, text \\u0000 and é stay' };
      await fs.appendFile(file, lines(hidden, clean));
      const { status } = await poll();
      assert.deepEqual([status.processingFailures, status.lastError], [0, null]);
      const [first, second] = db.rows('suricata_events');
      assert.equal(first.raw_eve.payload_printable, 'id=1␀ UNION SELECT');
      assert.deepEqual(first.raw_eve.http, { hostname: 'a␀b.example', url: '/\ufffdx', 'k␀': ['␀'] });
      assert.deepEqual(second.raw_eve, clean, 'ordinary text is untouched');
      assert.deepEqual(db.rows('anomalies').map((r) => r.event), ['Test␀rule', clean.alert.signature]);
      assert.equal(db.rows('anomalies')[0].suricata_event_id, first.id);
    }),

  'distinct events in one millisecond are kept; exact repeats are not': () =>
    withLog(async (file, db, poll) => {
      const a = flow(1, { timestamp: '2026-12-22T08:13:53.233593+0000' });
      const b = flow(1, { timestamp: '2026-12-22T08:13:53.233594+0000' });
      await fs.appendFile(file, lines(a, b, a));
      const result = await poll();
      assert.equal(result.ingestResult?.duplicateCount, 1);
      assert.equal(db.rows('suricata_events').length, 2);
    }),

  're-reading an alert keeps the analyst status': () =>
    withLog(async (file, db, poll) => {
      const text = lines(alert(1));
      await fs.appendFile(file, text);
      await poll();
      db.rows('anomalies')[0].status = 'CONFIRMED';
      await fs.appendFile(file, text);
      await poll();
      assert.equal(db.rows('anomalies').length, 1);
      assert.equal(db.rows('anomalies')[0].status, 'CONFIRMED');
    }),

  'silent sensor is reported offline, then recovers': () =>
    withLog(async (file, _db, poll) => {
      const old = new Date(Date.now() - 10 * 60_000);
      await fs.utimes(file, old, old);
      assert.equal((await poll()).status.status, 'offline');
      await fs.appendFile(file, lines({ timestamp: now(), event_type: 'stats', stats: { uptime: 1 } }));
      assert.equal((await poll()).status.status, 'healthy');
    }),

  'missing log file is an error': () =>
    withLog(async (file, _db, poll) => {
      await fs.rm(file);
      assert.equal((await poll()).status.status, 'error');
    }),

  'restart resumes where it stopped; database outage does not skip events': () =>
    withLog(async (file, db, poll) => {
      await fs.appendFile(file, lines(flow(1)));
      await poll();
      resetSuricataWatcherStateForTest();
      await fs.appendFile(file, lines(flow(2)));
      db.failure = (table, op) => (table === 'sensor_health' && op === 'select' ? { code: '', message: 'fetch failed' } : null);
      assert.equal((await poll()).status.status, 'degraded');
      db.failure = null;
      const resumed = await poll();
      assert.equal(resumed.ingestResult?.parsedCount, 1);
      assert.equal(resumed.status.eventsIngested, 2);
    }),

  'log unreadable at startup keeps the saved position': () =>
    withLog(async (file, db, poll) => {
      await fs.appendFile(file, lines(flow(1)));
      await poll();
      const saved = db.rows('sensor_health')[0].details.bytesOffset;
      resetSuricataWatcherStateForTest();
      await fs.rename(file, `${file}.away`);
      assert.equal((await poll()).status.status, 'error');
      assert.equal(db.rows('sensor_health')[0].status, 'error');
      assert.equal(db.rows('sensor_health')[0].details.bytesOffset, saved);
      await fs.rename(`${file}.away`, file);
      assert.equal((await poll()).ingestResult, null);
    }),

  'log truncated while stopped is read from the start': () =>
    withLog(async (file, db, poll) => {
      await fs.appendFile(file, lines(flow(1), flow(2)));
      await poll();
      resetSuricataWatcherStateForTest();
      await fs.writeFile(file, lines(flow(3)));
      await poll();
      assert.equal(db.rows('suricata_events').length, 3);
    }),

  'overlapping polls run once': () =>
    withLog(async (file, _db, poll) => {
      await fs.appendFile(file, lines(flow(1)));
      await Promise.all([poll(), poll(), poll()]);
      assert.equal((await poll()).status.eventsIngested, 1);
    }),

  'assets use observed addresses and SSH alone is not an alert': async () => {
    const { events } = parseSuricataEveInput({ events: [flow(1)] });
    assert.equal(events[0].asset, '172.22.0.3');
    await withLog(async (file, db, poll) => {
      await fs.appendFile(file, lines(flow(1, { event_type: 'ssh', dest_port: 22, ssh: {} })));
      await poll();
      assert.equal(db.rows('anomalies').length, 0);
    });
  },

  'live telemetry excludes simulated rows and pages past 1000': async () => {
    const db = new FakeSupabase();
    setSupabaseClientsForTest(db.client);
    for (let i = 0; i < 1500; i += 1) db.rows('network_flows').push({ source_type: 'suricata_eve', bytes: 10, recorded_at: now() });
    db.rows('network_flows').push({ source_type: 'simulated', bytes: 1e9, recorded_at: now() });
    db.rows('anomalies').push(
      { source_type: 'suricata_eve', status: 'UNREVIEWED', observed_at: now() },
      { source_type: 'simulated', status: 'UNREVIEWED', observed_at: now() }
    );
    const { telemetry } = await getLiveTelemetry();
    assert.deepEqual(telemetry?.totals, { bytes: 15000, flows: 1500, unreviewedAlerts: 1, reviewedAlerts: 0 });
    assert.equal(telemetry?.truncated, false);
  },

  'write endpoints need the token; reads do not': async () => {
    const db = new FakeSupabase();
    db.rows('anomalies').push({ id: 'a1', status: 'UNREVIEWED' });
    setSupabaseClientsForTest(db.client);
    const server = http.createServer(vercelApp);
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const { port } = server.address() as { port: number };
    const token = process.env.CYBERORBIT_API_TOKEN!;
    const post = (route: string, auth?: string) =>
      fetch(`http://127.0.0.1:${port}${route}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...(auth ? { Authorization: `Bearer ${auth}` } : {}) },
        body: JSON.stringify({ status: 'CONFIRMED' }),
      });
    try {
      const routes = ['/copilot', '/simulate-attack', '/analyze-packet', '/suricata/poll', '/suricata/eve', '/anomalies/a1/status', '/attack-chains/correlate'];
      for (const route of routes) {
        assert.equal((await post(`/api${route}`)).status, 401, route);
        assert.equal((await post(route)).status, 401, `${route} (Vercel root mount)`);
      }
      assert.equal((await post('/api/anomalies/a1/status', 'wrong')).status, 401);
      assert.equal(db.rows('anomalies')[0].status, 'UNREVIEWED');
      assert.equal((await post('/api/anomalies/a1/status', token)).status, 200);
      assert.equal(db.rows('anomalies')[0].status, 'CONFIRMED');
      assert.equal((await post('/api/anomalies/nope/status', token)).status, 404);
      assert.equal((await fetch(`http://127.0.0.1:${port}/api/telemetry/live`)).status, 200);
      delete process.env.CYBERORBIT_API_TOKEN;
      assert.equal((await post('/api/suricata/poll', token)).status, 503, 'fails closed');
    } finally {
      process.env.CYBERORBIT_API_TOKEN = token;
      await new Promise<void>((r) => server.close(() => r()));
    }
  },

  'server binds to this machine by default': async () => {
    delete process.env.HOST;
    delete process.env.RENDER;
    assert.equal(resolveBindHost(), '127.0.0.1');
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
