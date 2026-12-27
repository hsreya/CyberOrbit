import './test-env.ts';
import assert from 'node:assert/strict';
import http from 'node:http';
import vercelApp from '../api/index.ts';
import { setSupabaseClientsForTest } from '../server/db/supabaseAdmin.ts';
import { TECHNIQUES } from '../server/engines/mitre.ts';
import { buildCoverage, evaluate, readRun } from '../server/engines/selfTest.ts';
import { FakeSupabase } from './fake-supabase.ts';

const START = 1_800_000_000;
const recording = {
  slotSeconds: 720,
  scenarios: ['port_scan', 'botnet', 'normal'].map((id, n) => ({ id, start: START + n * 720, seconds: 60, packets: 10 })),
};
const at = (s: number) => new Date((START + s) * 1000).toISOString();
let id = 1;
const alert = (s: number, signature: string) => ({
  timestamp: at(s), event_type: 'alert', flow_id: id++, src_ip: '203.0.113.50', src_port: 4000, dest_ip: '192.168.10.50', dest_port: 80, proto: 'TCP',
  alert: { signature, signature_id: 1, category: 'x', severity: 2, action: 'allowed' },
});
const scan = (from: number, ports = 1000) =>
  Array.from({ length: ports }, (_, i) => ({
    timestamp: at(0), event_type: 'flow', flow_id: id++, src_ip: '203.0.113.50', src_port: 4000, dest_ip: '192.168.10.50', dest_port: 1 + i, proto: 'TCP',
    flow: { pkts_toserver: 1, pkts_toclient: 1, bytes_toserver: 60, bytes_toclient: 60, start: at(from + i * 0.02), end: at(from + i * 0.02), state: 'closed', reason: 'shutdown' },
    tcp: { syn: true, rst: true },
  }));
const lines = async function* (...l: string[]) { yield* l; };
const judge = (events: object[]) => Object.fromEntries(evaluate(events as any, recording).map((s) => [s.id, s]));
const result = (events: object[], rules: Record<string, number> = {}) => ({ finishedAt: '', durationMs: 1, suricataVersion: '8', activeRules: 9, rulesByTechnique: rules, scenarios: evaluate(events as any, recording) });

const tests: Record<string, () => Promise<void>> = {
  'silence means missed for an attack and correct for normal traffic': async () => {
    const r = judge([]);
    assert.deepEqual([r.port_scan.outcome, r.botnet.outcome, r.normal.outcome], ['missed', 'missed', 'quiet']);
  },

  'alerts count for their own scenario, with the first time': async () => {
    const r = judge([alert(9, 'ET SCAN Nmap Port Scan'), alert(4, 'ET SCAN Nmap Port Scan'), alert(1450, 'ET DNS Query for .to TLD')]);
    assert.deepEqual([r.port_scan.outcome, r.port_scan.named, r.port_scan.hits[0].seconds, r.port_scan.hits[0].count], ['caught', true, 4, 2]);
    assert.equal(r.botnet.outcome, 'missed');
    assert.equal(r.normal.outcome, 'false_alarm');
  },

  'notes about odd packets are not detections': async () => {
    assert.equal(judge([alert(730, 'SURICATA STREAM CLOSEWAIT FIN out of window')]).botnet.outcome, 'missed');
  },

  'an alert that names another attack is caught but not named': async () => {
    const r = judge([alert(730, 'ET SCAN Nmap Port Scan')]).botnet;
    assert.deepEqual([r.outcome, r.named], ['caught', false]);
  },

  'behavior model includes the wait before Suricata logs a connection': async () => {
    const r = judge(scan(0)).port_scan;
    assert.deepEqual([r.outcome, r.hits.length, r.hits[0].detector, r.hits[0].count], ['caught', 1, 'behavior_model', 1]);
    assert.ok(r.hits[0].seconds >= 60 && r.hits[0].seconds <= 90, String(r.hits[0].seconds));
  },

  'map puts test results above rules and admits blind spots': async () => {
    assert.deepEqual(buildCoverage(null), []);
    const map = Object.fromEntries(buildCoverage(result([alert(4, 'ET SCAN Nmap Port Scan')], { T1071: 7348, T1566: 1 })).map((c) => [c.techniqueId, c]));
    assert.deepEqual([map.T1595.state, map.T1071.state, map.T1566.state, map.T1557.state], ['caught', 'missed', 'untested', 'blind']);
    assert.match(map.T1071.note, /7348 rules exist, but none matched/);
    assert.equal(new Set(TECHNIQUES.map((t) => t.techniqueId)).size, TECHNIQUES.length);
  },

  'incomplete run gives an error, never "everything missed"': async () => {
    const record = JSON.stringify(alert(1, 'x'));
    await assert.rejects(readRun(lines('#version 8.0.3', '#rules 10', record)), /did not finish/);
    await assert.rejects(readRun(lines('#rules 10', '#end')), /did not finish/);
    await assert.rejects(readRun(lines('#rules 0', record, '#end')), /did not finish/);
    const ok = await readRun(lines('#version 8.0.3', '#rules 10', '#technique T1071 5', record, '#end'));
    assert.deepEqual([ok.activeRules, ok.rulesByTechnique, ok.records.length], [10, { T1071: 5 }, 1]);
  },

  'endpoints need the token and explain when Suricata is not here': async () => {
    const db = new FakeSupabase();
    setSupabaseClientsForTest(db.client);
    const server = http.createServer(vercelApp);
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const base = `http://127.0.0.1:${(server.address() as { port: number }).port}/api/self-test`;
    const headers = { Authorization: `Bearer ${process.env.CYBERORBIT_API_TOKEN}` };
    try {
      assert.equal((await fetch(base)).status, 401);
      assert.equal((await fetch(`${base}/run`, { method: 'POST' })).status, 401);
      const status = await (await fetch(base, { headers })).json();
      assert.equal(status.available, false);
      const run = await fetch(`${base}/run`, { method: 'POST', headers });
      assert.equal(run.status, 409);
      assert.match((await run.json()).error, /SURICATA_WSL_DISTRO/);
      assert.equal(db.tables.size, 0, 'the self-test never touches the database');
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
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
