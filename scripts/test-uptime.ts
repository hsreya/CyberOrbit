import './test-env.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { setSupabaseClientsForTest } from '../server/db/supabaseAdmin.ts';
import { extendPeriods, getSensorHistory, recordHeartbeats, resetSensorUptimeForTest } from '../server/engines/sensorUptime.ts';
import { pollConfiguredSuricataEveFile, resetSuricataWatcherStateForTest } from '../server/engines/suricataIngestor.ts';
import { FakeSupabase } from './fake-supabase.ts';

const MIN = 60_000;
/** One stats record every 8 seconds between two times, from a Suricata started at `boot`. */
const beats = (from: number, to: number, boot: number, drops = 0) => {
  const out = [];
  for (let at = from; at <= to; at += 8000) out.push({ at, uptimeSec: Math.floor((at - boot) / 1000), drops });
  return out;
};
const toLog = (list: ReturnType<typeof beats>) =>
  list.map((b) => JSON.stringify({
    timestamp: new Date(b.at).toISOString().replace('Z', '+0000'), event_type: 'stats',
    stats: { uptime: b.uptimeSec, capture: { kernel_drops: b.drops } },
  }) + '\n').join('');

async function setup(run: (db: FakeSupabase, file: string) => Promise<void>) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'cyberorbit-uptime-'));
  const db = new FakeSupabase();
  setSupabaseClientsForTest(db.client);
  resetSuricataWatcherStateForTest();
  const file = path.join(dir, 'eve.json');
  await fs.writeFile(file, '');
  try {
    await run(db, file);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
    resetSuricataWatcherStateForTest();
  }
}

const tests: Record<string, () => Promise<void>> = {
  'the log fills in past days, and tells a pause from a restart': () =>
    setup(async (db, file) => {
      const now = Date.now();
      const t = now - 100 * MIN;
      await fs.writeFile(file, toLog([
        ...beats(t, t + 20 * MIN, t),
        ...beats(t + 50 * MIN, t + 60 * MIN, t), // same Suricata: paused
        ...beats(t + 80 * MIN, now, t + 80 * MIN), // new Suricata: stopped
      ]));
      await recordHeartbeats(file, []);
      const h = await getSensorHistory(undefined);
      assert.equal(db.rows('sensor_uptime').length, 3);
      assert.deepEqual(h.gaps.map((g) => g.reason), ['stopped', 'paused']);
      assert.equal(h.watching, true);
      assert.ok(h.watchedPercent! >= 48 && h.watchedPercent! <= 50, `watched ${h.watchedPercent}`);
      assert.ok(Math.abs(Date.parse(h.from) - t) < 1000, 'time before the first record does not count');
    }),

  'reading the same records again changes nothing': () =>
    setup(async (db, file) => {
      const now = Date.now();
      const list = beats(now - 10 * MIN, now, now - 10 * MIN);
      await fs.writeFile(file, toLog(list));
      await recordHeartbeats(file, list);
      const before = structuredClone(db.rows('sensor_uptime'));
      await recordHeartbeats(file, list);
      resetSensorUptimeForTest();
      await recordHeartbeats(file, []);
      assert.deepEqual(db.rows('sensor_uptime'), before);
      assert.equal(before.length, 1);
    }),

  'time in which only CyberOrbit was off is not a gap': () =>
    setup(async (db, file) => {
      const now = Date.now();
      const boot = now - 60 * MIN;
      await fs.writeFile(file, toLog(beats(boot, boot + 10 * MIN, boot)));
      await recordHeartbeats(file, []);
      resetSensorUptimeForTest(); // CyberOrbit stops, Suricata goes on
      await fs.writeFile(file, toLog(beats(boot, now, boot)));
      await recordHeartbeats(file, []);
      const h = await getSensorHistory(undefined);
      assert.equal(db.rows('sensor_uptime').length, 1);
      assert.deepEqual([h.gaps.length, h.watching], [0, true]);
    }),

  'a sensor that is silent now is shown as an open gap': () =>
    setup(async (_db, file) => {
      const now = Date.now();
      await fs.writeFile(file, toLog(beats(now - 60 * MIN, now - 30 * MIN, now - 60 * MIN)));
      await recordHeartbeats(file, []);
      const h = await getSensorHistory(undefined);
      assert.equal(h.watching, false);
      assert.deepEqual([h.gaps[0].to, h.gaps[0].reason], [null, 'unknown']);
      assert.ok(h.watchedPercent! >= 49 && h.watchedPercent! <= 50);
    }),

  'a gap that began before the asked time is still shown': () =>
    setup(async (_db, file) => {
      const now = Date.now();
      await fs.writeFile(file, toLog([...beats(now - 300 * MIN, now - 200 * MIN, 0), ...beats(now - 50 * MIN, now, now - 50 * MIN)]));
      await recordHeartbeats(file, []);
      const h = await getSensorHistory(new Date(now - 100 * MIN).toISOString());
      assert.equal(h.gaps.length, 1);
      assert.ok(h.watchedPercent! >= 49 && h.watchedPercent! <= 50, `watched ${h.watchedPercent}`);
    }),

  'missed packets are counted, also after a restart of the counter': async () => {
    const list = [
      { at: 0, uptimeSec: 100, drops: 5 }, // before our first record: unknown since when
      { at: 8000, uptimeSec: 108, drops: 9 },
      { at: 16000, uptimeSec: 2, drops: 3 }, // restarted
    ];
    assert.deepEqual(extendPeriods(null, list, MIN).map((p) => p.dropped), [4, 3]);
  },

  'a failed save is repaired later and never blocks alerts': () =>
    setup(async (db, file) => {
      const now = Date.now();
      const poll = () => pollConfiguredSuricataEveFile({ evePath: file, initialPosition: 'end' });
      await poll();
      db.failure = (table) => (table === 'sensor_uptime' ? { code: 'PGRST205', message: 'missing' } : null);
      resetSensorUptimeForTest();
      const alert = { timestamp: new Date(now).toISOString(), event_type: 'alert', flow_id: 7, src_ip: '10.0.0.5', dest_ip: '10.0.0.6', alert: { signature: 'Test', severity: 2 } };
      await fs.appendFile(file, toLog(beats(now - 5 * MIN, now, now - 5 * MIN)) + JSON.stringify(alert) + '\n');
      const result = await poll();
      assert.equal(result.status.status, 'healthy');
      assert.equal(db.rows('anomalies').length, 1);
      assert.match((await getSensorHistory(undefined)).error!, /007_sensor_uptime/);
      db.failure = null;
      resetSensorUptimeForTest(); // stands for the one-minute wait
      await poll();
      const h = await getSensorHistory(undefined);
      assert.deepEqual([h.available, h.periods.length, h.gaps.length], [true, 1, 0]);
    }),

  'a wrong or very old start time is limited': () =>
    setup(async () => {
      for (const since of ['nonsense', ['a'], '1970-01-01T00:00:00Z']) {
        const h = await getSensorHistory(since);
        assert.ok(Date.now() - Date.parse(h.from) <= 31.1 * 86_400_000);
        assert.deepEqual([h.available, h.watchedPercent], [true, null]);
      }
    }),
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
