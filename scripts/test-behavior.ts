import './test-env.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setSupabaseClientsForTest } from '../server/db/supabaseAdmin.ts';
import { anomalyScore, behaviorModel, resetBehaviorDetectorForTest } from '../server/engines/behaviorDetector.ts';
import { buildFeatures, type FlowSample } from '../server/engines/behaviorFeatures.ts';
import {
  correlateAndPersistSuricataAnomalies,
  ingestSuricataEvePayload,
} from '../server/engines/suricataIngestor.ts';
import { FakeSupabase } from './fake-supabase.ts';

const START = Date.parse('2026-12-27T06:00:00.000Z');
let flowId = 1;
/** A finished connection as Suricata writes it. */
function flow(second: number, src: string, dst: string, port: number, o: Partial<{ out: number; back: number; bout: number; bback: number; age: number; rst: boolean }> = {}) {
  const { out = 12, back = 14, bout = 1800, bback = 9000, age = 3, rst = false } = o;
  const at = (s: number) => new Date(START + s * 1000).toISOString();
  return {
    timestamp: at(second + age), event_type: 'flow', flow_id: flowId++, src_ip: src, src_port: 40000, dest_ip: dst, dest_port: port, proto: 'TCP',
    flow: { pkts_toserver: out, pkts_toclient: back, bytes_toserver: bout, bytes_toclient: bback, start: at(second), end: at(second + age), state: 'closed' },
    tcp: { syn: true, rst, fin: !rst },
  };
}
const LAPTOP = '192.168.1.20';
const SERVER = '192.168.1.10';
const scan = (from: number, ports = 1000, src = LAPTOP) =>
  Array.from({ length: ports }, (_, i) => flow(from + i * 0.02, src, SERVER, 1 + i, { out: 1, back: 1, bout: 60, bback: 60, age: 0, rst: true }));

function setup() {
  resetBehaviorDetectorForTest();
  const db = new FakeSupabase();
  setSupabaseClientsForTest(db.client);
  return db;
}
const behavior = (db: FakeSupabase) => db.rows('anomalies').filter((r) => r.id.startsWith('beh-'));

const tests: Record<string, () => Promise<void>> = {
  'server gives the same features and scores as Python': async () => {
    const fixture = JSON.parse(fs.readFileSync(new URL('./fixtures/behavior-parity.json', import.meta.url), 'utf8'));
    const flows: FlowSample[] = fixture.flows.map((values: any[], i: number) => {
      const r = Object.fromEntries(fixture.columns.map((c: string, k: number) => [c, values[k]]));
      return { ...r, id: String(i), pktsOut: r.pkts_out, pktsIn: r.pkts_in, bytesOut: r.bytes_out, bytesIn: r.bytes_in };
    });
    const rows = buildFeatures(flows);
    for (const { index, features, score } of fixture.expected) {
      features.forEach((v: number, k: number) =>
        assert.ok(Math.abs(v - rows[index][k]) <= 1e-5 * Math.max(1, Math.abs(v)), `flow ${index} ${behaviorModel.features[k]}: ${rows[index][k]} vs ${v}`)
      );
      assert.ok(Math.abs(score - anomalyScore(rows[index])) < 1e-6, `flow ${index} score`);
    }
    assert.equal(rows.filter((r) => anomalyScore(r) >= behaviorModel.threshold).length, fixture.flagged);
  },

  'everyday traffic raises nothing': async () => {
    const db = setup();
    const events = Array.from({ length: 400 }, (_, i) => flow(i * 1.5, LAPTOP, `198.51.100.${(i % 40) + 1}`, i % 5 ? 443 : 80, { out: 5 + (i % 30), back: 6 + (i % 40), bout: 700 + i * 9, bback: 3000 + i * 50, age: i % 20 }));
    // The shape of the ordinary Ubuntu connections that the rejected Random Forest flagged.
    events.push(...[610, 700, 820].map((s) => flow(s, '172.22.0.3', '198.51.100.99', 80, { out: 4, back: 2, bout: 272, bback: 140, age: 1 })));
    await ingestSuricataEvePayload({ events });
    assert.equal(behavior(db).length, 0);
  },

  'port sweep raises one explained alert and one incident': async () => {
    const db = setup();
    const { anomalies } = await ingestSuricataEvePayload({ events: scan(0) });
    await correlateAndPersistSuricataAnomalies(anomalies);
    const [alert, ...others] = behavior(db);
    assert.equal(others.length, 0);
    assert.deepEqual([alert.ip, alert.asset, alert.severity, alert.status, alert.suricata_event_id], [LAPTOP, SERVER, 'MEDIUM', 'UNREVIEWED', null]);
    assert.match(alert.payload_snippet, /not proof of an attack: .*different ports tried in 60 s \(normally up to \d+\)/);
    assert.equal(db.rows('incidents').length, 1);
    assert.deepEqual(db.rows('incidents')[0].mitre_techniques, [], 'the model does not claim a technique');
  },

  'odd connection without a concrete reason raises nothing': async () => {
    const db = setup();
    const odd = flow(0, LAPTOP, SERVER, 9999, { out: 90000, back: 0, bout: 130_000_000, bback: 0, age: 3000, rst: true });
    const sample = { id: 'x', start: 0, duration: 3000, src: LAPTOP, dst: SERVER, dport: 9999, proto: 'TCP', pktsOut: 90000, pktsIn: 0, bytesOut: 130_000_000, bytesIn: 0, rst: true, fin: false };
    assert.ok(anomalyScore(buildFeatures([sample])[0]) >= behaviorModel.threshold, 'the model alone would flag it');
    await ingestSuricataEvePayload({ events: [odd] });
    assert.equal(behavior(db).length, 0);
  },

  'connection flood raises an alert': async () => {
    const db = setup();
    await ingestSuricataEvePayload({ events: Array.from({ length: 4500 }, (_, i) => flow(i * 0.012, '203.0.113.50', SERVER, 80, { out: 8, back: 6, bout: 500, bback: 11600, age: 1.5 })) });
    assert.equal(behavior(db).length, 1);
    assert.match(behavior(db)[0].payload_snippet, /connections/);
  },

  'sweep split across reads is still seen': async () => {
    const db = setup();
    const events = scan(0);
    for (let i = 0; i < events.length; i += 50) await ingestSuricataEvePayload({ events: events.slice(i, i + 50) });
    assert.equal(behavior(db).length, 1);
  },

  'retry after a failed save adds no duplicate and keeps the analyst status': async () => {
    const db = setup();
    const events = scan(0);
    db.failure = (table) => (table === 'anomalies' ? { code: '', message: 'fetch failed' } : null);
    assert.equal((await ingestSuricataEvePayload({ events })).persistence.anomalies.persisted, false);
    db.failure = null;
    await ingestSuricataEvePayload({ events });
    assert.equal(behavior(db).length, 1);
    behavior(db)[0].status = 'DISMISSED';
    await ingestSuricataEvePayload({ events });
    assert.deepEqual(behavior(db).map((r) => r.status), ['DISMISSED']);
  },

  'simulated traffic and incomplete records are ignored': async () => {
    const db = setup();
    await ingestSuricataEvePayload({ events: scan(0) }, 'simulated');
    await ingestSuricataEvePayload({ events: [{ ...flow(0, LAPTOP, SERVER, 80), flow: {} }, { ...flow(0, LAPTOP, SERVER, 80), flow: undefined, tcp: undefined }] });
    assert.equal(behavior(db).length, 0);
  },

  'busy sensor stays fast': async () => {
    setup();
    await ingestSuricataEvePayload({ events: Array.from({ length: 20000 }, (_, i) => flow(i * 0.02, `192.168.1.${(i % 200) + 1}`, `198.51.100.${(i % 250) + 1}`, 443)) });
    const began = Date.now();
    await ingestSuricataEvePayload({ events: [flow(401, LAPTOP, SERVER, 443)] });
    assert.ok(Date.now() - began < 1500, `took ${Date.now() - began} ms`);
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
