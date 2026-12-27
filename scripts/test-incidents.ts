import './test-env.ts';
import assert from 'node:assert/strict';
import http from 'node:http';
import vercelApp from '../api/index.ts';
import { setSupabaseClientsForTest } from '../server/db/supabaseAdmin.ts';
import { fetchPersistedAttackChains } from '../server/engines/attackChainEngine.ts';
import { correlateIntoIncidents, setIncidentStatus } from '../server/engines/incidentStore.ts';
import { mapEventToMitre } from '../server/engines/mitre.ts';
import { ingestSuricataEvePayload } from '../server/engines/suricataIngestor.ts';
import { FakeSupabase } from './fake-supabase.ts';

const START = Date.parse('2026-12-27T06:00:00.000Z');
const SERVER = '192.168.1.10';
const LAPTOP = '192.168.1.55';
const ATTACKER = '203.0.113.9';

let flowId = 1;
function alert(minute: number, src: string, dest: string, signature: string, extra: { sid?: number; metadata?: object } = {}) {
  return {
    timestamp: new Date(START + minute * 60_000).toISOString(),
    event_type: 'alert', flow_id: flowId++, src_ip: src, src_port: 40000, dest_ip: dest, dest_port: 443, proto: 'TCP',
    alert: { signature, signature_id: extra.sid ?? 1, category: 'Misc activity', severity: 2, action: 'allowed', metadata: extra.metadata },
  };
}

/** Runs events through the same path the collector uses. */
async function observe(events: object[], origin: 'suricata_eve' | 'simulated' = 'suricata_eve') {
  const { anomalies } = await ingestSuricataEvePayload({ events }, origin);
  return correlateIntoIncidents(anomalies);
}

function setup() {
  const db = new FakeSupabase();
  setSupabaseClientsForTest(db.client);
  return db;
}

const mitre = (event: string, ip = ATTACKER) => mapEventToMitre({ event, ip, payloadSnippet: '' } as any)?.techniqueId ?? null;

const tests: Record<string, () => Promise<void>> = {
  'multi-step attack over 80 minutes stays one incident': async () => {
    const db = setup();
    const steps = [
      alert(0, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan'),
      alert(20, ATTACKER, SERVER, 'ET WEB_SERVER SQL Injection Attempt'),
      alert(40, SERVER, '198.51.100.7', 'ET MALWARE Reverse Shell CnC Beacon'),
      alert(60, SERVER, LAPTOP, 'ET SCAN Internal Port Scan'),
      alert(80, LAPTOP, '198.51.100.7', 'ET MALWARE Reverse Shell CnC Beacon'),
    ];
    const ids = new Set<string>();
    for (const step of steps) {
      const { incidents } = await observe([step]);
      assert.equal(incidents.length, 1);
      ids.add(incidents[0].id);
    }
    assert.equal(ids.size, 1, 'incident ID must not change');
    assert.equal(db.rows('incidents').length, 1);
    const [incident] = (await fetchPersistedAttackChains()).incidents;
    assert.equal(incident.eventCount, 5);
    assert.equal(incident.timeline.length, 5);
    assert.equal(incident.firstSeen, steps[0].timestamp);
    assert.ok(incident.edges.some((e) => e.relationshipType === 'PROGRESSED_TO'));
    assert.ok(incident.edges.some((e) => /later became a source/.test(e.evidenceSummary)), 'pivot is explained');
  },

  'unrelated activity is not grouped': async () => {
    const db = setup();
    await observe([
      alert(0, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan'),
      alert(1, '198.51.100.20', SERVER, 'ET WEB_SERVER SQL Injection Attempt'), // other source, same server
      alert(1, '198.51.100.21', LAPTOP, 'ET INFO Unusual User-Agent'), // only close in time
      alert(120, ATTACKER, SERVER, 'ET WEB_SERVER SQL Injection Attempt'), // same source, two hours later
    ]);
    assert.equal(db.rows('incidents').length, 4);
  },

  'distributed flood from many sources is one incident': async () => {
    const db = setup();
    await observe(Array.from({ length: 30 }, (_, i) => alert(i / 10, `198.51.100.${i + 1}`, SERVER, 'ET DOS SYN Flood Inbound')));
    assert.equal(db.rows('incidents').length, 1);
    assert.equal(db.rows('incidents')[0].source_ips.length, 30);
  },

  'late evidence merges two incidents into the one being investigated': async () => {
    const db = setup();
    const first = (await observe([alert(0, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan')])).incidents[0].id;
    const second = (await observe([alert(50, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan')])).incidents[0].id;
    assert.notEqual(first, second);
    await setIncidentStatus(second, 'INVESTIGATING');
    const { incidents } = await observe([alert(25, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan')]);
    assert.deepEqual(incidents.map((i) => [i.id, i.eventCount, i.status]), [[second, 3, 'INVESTIGATING']]);
    const closed = db.rows('incidents').find((r) => r.id === first)!;
    assert.equal(closed.status, 'RESOLVED');
    assert.match(closed.summary, new RegExp(`^Merged into ${second}`));
    const again = await observe([alert(55, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan')]);
    assert.deepEqual(again.incidents.map((i) => [i.id, i.eventCount]), [[second, 4]]);
  },

  'new alerts never overwrite the analyst status': async () => {
    const db = setup();
    const { id } = (await observe([alert(0, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan')])).incidents[0];
    for (const [i, status] of (['INVESTIGATING', 'CONTAINED'] as const).entries()) {
      await setIncidentStatus(id, status);
      const { incidents } = await observe([alert(i + 1, ATTACKER, SERVER, 'ET WEB_SERVER SQL Injection Attempt')]);
      assert.equal(incidents[0].status, status);
      assert.equal(db.rows('incidents')[0].status, status);
    }
    assert.equal(db.rows('incidents')[0].event_count, 3);
  },

  'activity after an incident is resolved opens a new one': async () => {
    const db = setup();
    const { id } = (await observe([alert(0, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan')])).incidents[0];
    await setIncidentStatus(id, 'RESOLVED');
    const { incidents } = await observe([alert(5, ATTACKER, SERVER, 'ET WEB_SERVER SQL Injection Attempt')]);
    assert.notEqual(incidents[0].id, id);
    assert.equal(incidents[0].status, 'OPEN');
    const closed = db.rows('incidents').find((r) => r.id === id)!;
    assert.deepEqual([closed.status, closed.event_count], ['RESOLVED', 1]);
  },

  'large burst stays one incident with a full count': async () => {
    const db = setup();
    const began = Date.now();
    await observe(Array.from({ length: 700 }, (_, i) => alert(i / 100, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan')));
    await observe([alert(8, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan')]);
    assert.equal(db.rows('incidents').length, 1);
    assert.equal(db.rows('incidents')[0].event_count, 701);
    assert.equal(Date.parse(db.rows('incidents')[0].first_seen), START);
    assert.ok(db.rows('incident_relationships').length <= 701 * 4 + 50, 'links grow linearly');
    assert.ok(Date.now() - began < 10_000, `took ${Date.now() - began} ms`);
  },

  'failed save is retried without a duplicate': async () => {
    const db = setup();
    const events = [alert(0, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan')];
    db.failure = (table, op) => (table === 'incident_relationships' && op === 'upsert' ? { code: '', message: 'fetch failed' } : null);
    assert.equal((await observe(events)).persistence.persisted, false);
    db.failure = null;
    assert.equal((await observe(events)).persistence.persisted, true);
    assert.equal(db.rows('incidents').length, 1);
  },

  'unreadable history stops correlation instead of creating duplicates': async () => {
    const db = setup();
    await observe([alert(0, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan')]);
    db.failure = (table, op) => (table === 'incident_relationships' && op === 'select' ? { code: '', message: 'fetch failed' } : null);
    assert.equal((await observe([alert(1, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan')])).persistence.persisted, false);
    assert.equal(db.rows('incidents').length, 1);
  },

  'simultaneous requests do not open two incidents': async () => {
    const db = setup();
    await Promise.all([1, 2, 3].map((m) => observe([alert(m, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan')])));
    assert.equal(db.rows('incidents').length, 1);
    assert.equal(db.rows('incidents')[0].event_count, 3);
  },

  'simulated alerts never join a real incident': async () => {
    const db = setup();
    await observe([alert(0, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan')]);
    await observe([alert(1, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan')], 'simulated');
    assert.deepEqual(db.rows('incidents').map((r) => r.origin_type).sort(), ['simulated', 'suricata_eve']);
  },

  'MITRE mapping needs whole phrases and prefers the rule author': async () => {
    assert.equal(mitre('ET INFO Outbound resource request'), null); // contains "rce"
    assert.equal(mitre('ET INFO Async sync client'), null); // contains "syn"
    assert.equal(mitre('ET POLICY Unknown thing'), null);
    assert.equal(mitre('ET WEB_SERVER SQL Injection Attempt'), 'T1190');
    assert.equal(mitre('ET SCAN Nmap Port Scan'), 'T1595');
    assert.equal(mitre('ET SCAN Nmap Port Scan', SERVER), 'T1046');

    const db = setup();
    const metadata = { mitre_technique_id: ['T1486'], mitre_technique_name: ['Data_Encrypted_for_Impact'], mitre_tactic_name: ['Impact'] };
    await observe([alert(0, SERVER, ATTACKER, 'ET MALWARE Locker CnC Activity', { metadata })]);
    // A second, untagged alert forces a rebuild from storage: the tag must survive it.
    await observe([alert(1, SERVER, ATTACKER, 'ET INFO Something unusual')]);
    const [incident] = db.rows('incidents');
    assert.equal(incident.event_count, 2);
    assert.deepEqual(incident.mitre_techniques.map((t: any) => [t.techniqueId, t.basis, t.evidenceEventIds.length]), [['T1486', 'rule_metadata', 1]]);
  },

  'incident with no supported technique is stored without one': async () => {
    const db = setup();
    await observe([alert(0, SERVER, ATTACKER, 'ET INFO Something unusual'), alert(1, SERVER, ATTACKER, 'ET INFO Something unusual')]);
    const [incident] = db.rows('incidents');
    assert.deepEqual([incident.mitre_tactics, incident.mitre_techniques], [[], []]);
    assert.match(incident.title, /^2 related alerts: ET INFO Something unusual/);
  },

  'status endpoint checks token, value and incident': async () => {
    const db = setup();
    const { id } = (await observe([alert(0, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan')])).incidents[0];
    const server = http.createServer(vercelApp);
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const { port } = server.address() as { port: number };
    const post = async (target: string, status: string, token = process.env.CYBERORBIT_API_TOKEN) =>
      (await fetch(`http://127.0.0.1:${port}/api/incidents/${target}/status`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ status }),
      })).status;
    try {
      assert.equal(await post(id, 'CONTAINED', 'wrong'), 401);
      assert.equal(await post(id, 'DELETED'), 400);
      assert.equal(await post('inc-missing', 'CONTAINED'), 404);
      assert.equal(db.rows('incidents')[0].status, 'OPEN');
      assert.equal(await post(id, 'CONTAINED'), 200);
      assert.equal(db.rows('incidents')[0].status, 'CONTAINED');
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
