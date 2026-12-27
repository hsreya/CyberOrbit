import './test-env.ts';
import assert from 'node:assert/strict';
import { setSupabaseClientsForTest } from '../server/db/supabaseAdmin.ts';
import { resetBeaconDetectorForTest, steadyGap } from '../server/engines/beaconDetector.ts';
import { getInvestigation } from '../server/engines/investigation.ts';
import { correlateAndPersistSuricataAnomalies, ingestSuricataEvePayload } from '../server/engines/suricataIngestor.ts';
import { FakeSupabase } from './fake-supabase.ts';

const START = Date.parse('2026-12-27T06:00:00.000Z');
const PC = '192.168.1.20';
const SERVER = '203.0.113.50';
const at = (s: number) => new Date(START + s * 1000).toISOString();
let flowId = 1;
type Options = { src?: string; dst?: string; port?: number; proto?: string; back?: number };
const base = (s: number, { src = PC, dst = SERVER, port = 8080, proto = 'TCP' }: Options) => ({
  timestamp: at(s), flow_id: flowId++, src_ip: src, src_port: 40000, dest_ip: dst, dest_port: port, proto,
});
const visit = (s: number, o: Options = {}) => ({
  ...base(s, o), event_type: 'flow',
  flow: { pkts_toserver: 6, pkts_toclient: o.back ?? 4, bytes_toserver: 495, bytes_toclient: 368, start: at(s), end: at(s + 0.1), state: 'closed' },
});
const visits = (count: number, gap: number, o: Options = {}) => Array.from({ length: count }, (_, i) => visit(i * gap, o));

function setup() {
  resetBeaconDetectorForTest();
  const db = new FakeSupabase();
  setSupabaseClientsForTest(db.client);
  return db;
}
const found = (db: FakeSupabase) => db.rows('anomalies').filter((r) => r.id.startsWith('bcn-'));
async function alertsFor(events: object[], origin: 'suricata_eve' | 'simulated' = 'suricata_eve') {
  const db = setup();
  await ingestSuricataEvePayload({ events }, origin);
  return found(db).length;
}

const tests: Record<string, () => Promise<void>> = {
  'steady check-ins raise one explained alert and one incident': async () => {
    const db = setup();
    const { anomalies } = await ingestSuricataEvePayload({ events: visits(40, 10) });
    await correlateAndPersistSuricataAnomalies(anomalies);
    const [alert, ...others] = found(db);
    assert.equal(others.length, 0);
    assert.deepEqual([alert.ip, alert.asset, alert.severity, alert.status, alert.observed_at], [PC, PC, 'MEDIUM', 'UNREVIEWED', at(100)]);
    assert.match(alert.payload_snippet, /not proof: 192\.168\.1\.20 contacted 203\.0\.113\.50 port 8080 about every 10 seconds/);
    const [incident] = db.rows('incidents');
    assert.equal(db.rows('incidents').length, 1);
    assert.match(JSON.stringify(incident.mitre_techniques), /T1071/);
    const details = await getInvestigation(incident.id);
    assert.equal(details.evidence[0].origin, 'check_in_timing');
  },

  'a server reached by name raises nothing': async () => {
    const web = { ...base(1, {}), event_type: 'http', http: { hostname: 'news.example.com' } };
    const tls = { ...base(1, {}), event_type: 'tls', tls: { sni: 'news.example.com' } };
    const dns = { ...base(0, { dst: '192.168.1.1', port: 53, proto: 'UDP' }), event_type: 'dns', dns: { answers: [{ rrtype: 'A', rdata: SERVER }] } };
    for (const name of [web, tls, dns]) assert.equal(await alertsFor([name, ...visits(40, 10)]), 0, name.event_type);
  },

  'a bare address is not a name': async () => {
    for (const hostname of [SERVER, `${SERVER}:8080`, '', undefined]) {
      const web = { ...base(1, {}), event_type: 'http', http: { hostname } };
      assert.equal(await alertsFor([web, ...visits(40, 10)]), 1, String(hostname));
    }
  },

  'irregular, few, very fast or very slow visits raise nothing': async () => {
    const times = [0, 7, 61, 75, 190, 201, 330, 338, 460, 610, 622, 900, 960, 1300, 1311];
    assert.equal(await alertsFor(times.map((t) => visit(t))), 0);
    assert.equal(await alertsFor(visits(10, 10)), 0);
    assert.equal(await alertsFor(visits(40, 3)), 0);
    assert.equal(await alertsFor(visits(40, 1200)), 0);
  },

  'small timing changes and double connections are still steady': async () => {
    const wobble = [0, 3, -4, 5, -2, 4, -5, 1, -3, 2, 0, 5, -4];
    assert.ok(steadyGap(wobble.flatMap((w, i) => [i * 60 + w, i * 60 + w + 0.3])));
  },

  'only answered connections from our side to the outside count': async () => {
    assert.equal(await alertsFor(visits(40, 10, { dst: '192.168.1.10' })), 0, 'inside to inside');
    assert.equal(await alertsFor(visits(40, 10, { src: SERVER, dst: PC })), 0, 'outside to inside');
    assert.equal(await alertsFor(visits(40, 10, { dst: '239.255.255.250' })), 0, 'multicast');
    assert.equal(await alertsFor(visits(40, 10, { port: 123, proto: 'UDP' })), 0, 'clock sync');
    assert.equal(await alertsFor(visits(40, 10, { back: 0 })), 0, 'no answer');
    assert.equal(await alertsFor(visits(40, 10), 'simulated'), 0, 'simulated');
  },

  'split and repeated reads give one alert and keep the analyst status': async () => {
    const db = setup();
    const events = visits(40, 10);
    for (const e of events.slice(0, 10)) await ingestSuricataEvePayload({ events: [e] });
    db.failure = (table) => (table === 'anomalies' ? { code: '', message: 'fetch failed' } : null);
    await ingestSuricataEvePayload({ events: [events[10]] });
    db.failure = null;
    assert.equal(found(db).length, 0);
    await ingestSuricataEvePayload({ events: [events[10]] });
    assert.equal(found(db).length, 1, 'the retry saves it');
    found(db)[0].status = 'DISMISSED';
    await ingestSuricataEvePayload({ events: events.slice(5) });
    assert.deepEqual(found(db).map((r) => r.status), ['DISMISSED']);
  },

  'still calling the next day raises a new alert': async () => {
    assert.equal(await alertsFor(visits(110, 600)), 2); // 06:00 until 00:10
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
