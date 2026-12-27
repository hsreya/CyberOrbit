import './test-env.ts';
import assert from 'node:assert/strict';
import http from 'node:http';
import vercelApp from '../api/index.ts';
import { setSupabaseClientsForTest } from '../server/db/supabaseAdmin.ts';
import { correlateIntoIncidents } from '../server/engines/incidentStore.ts';
import { TECHNIQUES } from '../server/engines/mitre.ts';
import { ingestSuricataEvePayload } from '../server/engines/suricataIngestor.ts';
import { FakeSupabase } from './fake-supabase.ts';

const START = Date.parse('2026-12-27T06:00:00.000Z');
const SERVER = '192.168.1.10';
const ATTACKER = '203.0.113.9';
const at = (minute: number) => new Date(START + minute * 60_000).toISOString();
const alert = (minute: number, src: string, dest: string, signature: string, flowId: number) => ({
  timestamp: at(minute), event_type: 'alert', flow_id: flowId, src_ip: src, src_port: 40000, dest_ip: dest, dest_port: 443, proto: 'TCP',
  alert: { signature, signature_id: 7, category: 'Misc activity', severity: 2, action: 'allowed' },
});
const flow = (minute: number, flowId: number) => ({
  timestamp: at(minute), event_type: 'flow', flow_id: flowId, src_ip: ATTACKER, src_port: 40000, dest_ip: SERVER, dest_port: 443, proto: 'TCP',
  flow: { pkts_toserver: 5, pkts_toclient: 4, bytes_toserver: 500, bytes_toclient: 900, start: at(minute), end: at(minute), state: 'closed' },
});

async function observe(events: object[]) {
  const { anomalies } = await ingestSuricataEvePayload({ events });
  return correlateIntoIncidents(anomalies);
}

/** One stored incident with two alerts, plus an unrelated incident. */
async function setup() {
  const db = new FakeSupabase();
  setSupabaseClientsForTest(db.client);
  const { incidents } = await observe([
    alert(0, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan', 1),
    alert(2, ATTACKER, SERVER, 'ET WEB_SERVER SQL Injection Attempt', 2),
    flow(2, 2),
    flow(200, 2), // the same flow number, reused hours later
  ]);
  const other = (await observe([alert(500, '198.51.100.20', '192.168.1.99', 'ET SCAN Nmap Port Scan', 3)])).incidents[0];
  assert.equal(incidents.length, 1);
  return { db, id: incidents[0].id, alerts: incidents[0].timeline.map((t) => t.eventId), foreign: other.timeline[0].eventId };
}

let base = '';
async function call(method: string, path: string, body?: unknown, token: string | null = process.env.CYBERORBIT_API_TOKEN!) {
  const res = await fetch(`${base}/api/incidents/${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { code: res.status, body: await res.json() };
}
const read = async (id: string) => (await call('GET', `${id}/investigation`)).body;
const actor = 'Test Analyst';

const tests: Record<string, () => Promise<void>> = {
  'reading and writing need the token': async () => {
    const { db, id } = await setup();
    assert.equal((await call('GET', `${id}/investigation`, undefined, null)).code, 401);
    assert.equal((await call('GET', `${id}/investigation`, undefined, 'wrong')).code, 401);
    for (const path of ['notes', 'evidence', 'techniques', 'status']) assert.equal((await call('POST', `${id}/${path}`, {}, null)).code, 401);
    assert.equal(db.rows('incident_activity').length, 0);
    assert.equal((await call('GET', 'inc-missing/investigation')).code, 404);
  },

  'evidence shows the raw record and the same connection only': async () => {
    const { id, alerts } = await setup();
    const { evidence, evidenceTotal } = await read(id);
    assert.deepEqual([evidence.length, evidenceTotal], [2, 2]);
    const sqli = evidence.find((e: any) => /SQL/.test(e.title));
    assert.ok(alerts.includes(sqli.id));
    assert.equal(sqli.rawRecord.alert.signature_id, 7);
    assert.deepEqual([sqli.sourceIp, sqli.target, sqli.targetPort], [ATTACKER, SERVER, 443]);
    assert.equal(sqli.related.length, 1, 'the reused flow number is left out');
    assert.match(sqli.related[0].summary, /5 packets out, 4 back/);
  },

  'observation must cite evidence of this incident, hypothesis need not': async () => {
    const { db, id, alerts, foreign } = await setup();
    const note = (b: object) => call('POST', `${id}/notes`, { actor, note: 'text', ...b });
    assert.equal((await note({ type: 'observation' })).code, 400);
    assert.match((await note({ type: 'observation', evidenceIds: [foreign] })).body.error, /not part of this incident/);
    assert.equal((await note({ type: 'fact' })).code, 400);
    assert.equal((await note({ type: 'hypothesis', actor: ' ' })).code, 400);
    assert.equal((await note({ type: 'hypothesis', note: 'x'.repeat(4001) })).code, 400);
    assert.equal((await note({ type: 'hypothesis', evidenceIds: 'abc' })).code, 400);
    assert.equal(db.rows('incident_activity').length, 0);
    assert.equal((await note({ type: 'hypothesis' })).code, 200);
    assert.equal((await note({ type: 'observation', evidenceIds: [alerts[0], alerts[0]] })).code, 200);
    const { activity } = (await read(id)).history;
    assert.deepEqual(activity.map((a: any) => [a.kind, a.details.type, a.details.evidenceIds.length]), [['note', 'hypothesis', 0], ['note', 'observation', 1]]);
  },

  'evidence marks need a reason only when dismissing': async () => {
    const { db, id, alerts, foreign } = await setup();
    const mark = (b: object) => call('POST', `${id}/evidence`, { actor, eventId: alerts[0], ...b });
    assert.equal((await mark({ mark: 'not_relevant' })).code, 400);
    assert.equal((await mark({ mark: 'supports', eventId: foreign })).code, 400);
    assert.equal((await mark({ mark: 'supports' })).code, 200);
    assert.equal((await mark({ mark: 'not_relevant', note: 'Our own scanner' })).code, 200);
    assert.deepEqual(db.rows('incident_activity').map((r) => r.details.mark), ['supports', 'not_relevant'], 'both decisions are kept');
  },

  'MITRE decisions need evidence or a reason and never change the automatic mapping': async () => {
    const { db, id, alerts } = await setup();
    const before = structuredClone(db.rows('incidents').find((r) => r.id === id)!.mitre_techniques);
    const decide = (b: object) => call('POST', `${id}/techniques`, { actor, note: 'why', ...b });
    assert.equal((await decide({ techniqueId: 'T1110', decision: 'accepted' })).code, 400);
    assert.equal((await decide({ techniqueId: 'T9999', decision: 'accepted', evidenceIds: alerts })).code, 400);
    assert.equal((await decide({ techniqueId: 'T1110', tactic: 'Impact', decision: 'accepted', evidenceIds: alerts })).code, 400);
    assert.equal((await decide({ techniqueId: 'T1595', decision: 'rejected', note: '' })).code, 400);
    assert.equal((await decide({ techniqueId: 'T1110', decision: 'accepted', evidenceIds: [alerts[0]] })).code, 200);
    assert.equal((await decide({ techniqueId: 'T1595', decision: 'rejected' })).code, 200);
    assert.deepEqual(db.rows('incident_activity').map((r) => [r.details.techniqueName, r.details.tactic, r.details.decision]), [
      ['Brute Force', 'Credential Access', 'accepted'],
      ['Active Scanning', 'Reconnaissance', 'rejected'],
    ]);
    assert.deepEqual(db.rows('incidents').find((r) => r.id === id)!.mitre_techniques, before);
    assert.equal(new Set(TECHNIQUES.map((t) => t.techniqueId)).size, TECHNIQUES.length);
  },

  'status change records who, why and the outcome': async () => {
    const { db, id } = await setup();
    const change = (b: object) => call('POST', `${id}/status`, { actor, ...b });
    assert.equal((await change({ status: 'CONTAINED', outcome: 'false_alarm' })).code, 400);
    assert.equal((await change({ status: 'RESOLVED', outcome: 'whatever' })).code, 400);
    const ok = await change({ status: 'RESOLVED', expected: 'OPEN', outcome: 'false_alarm', note: 'Our own scanner' });
    assert.deepEqual([ok.code, ok.body.status, ok.body.audited], [200, 'RESOLVED', true]);
    const [entry] = db.rows('incident_activity');
    assert.deepEqual([entry.actor, entry.note, entry.details], [actor, 'Our own scanner', { outcome: 'false_alarm', from: 'OPEN', to: 'RESOLVED' }]);
  },

  'two analysts cannot silently overwrite each other': async () => {
    const { db, id } = await setup();
    await call('POST', `${id}/status`, { actor, status: 'CONTAINED', expected: 'OPEN' });
    const late = await call('POST', `${id}/status`, { actor: 'Second', status: 'RESOLVED', expected: 'OPEN' });
    assert.equal(late.code, 409);
    assert.match(late.body.error, /CONTAINED/);
    assert.equal(db.rows('incidents').find((r) => r.id === id)!.status, 'CONTAINED');
    assert.equal(db.rows('incident_activity').length, 1);
  },

  'before the SQL is run, status still works and says it was not recorded': async () => {
    const { db, id } = await setup();
    db.failure = (name) =>
      name === 'incident_activity' ? { code: 'PGRST205', message: 'no table' } : name === 'change_incident_status' ? { code: 'PGRST202', message: 'no function' } : null;
    const { body, code } = await call('POST', `${id}/status`, { status: 'CONTAINED' });
    assert.deepEqual([code, body.audited], [200, false]);
    assert.match(body.warning, /003_incident_investigation/);
    const view = await read(id);
    assert.deepEqual([view.status, view.evidence.length, view.history.available], ['CONTAINED', 2, false]);
    const note = await call('POST', `${id}/notes`, { actor, note: 'x', type: 'hypothesis' });
    assert.equal(note.code, 503);
    assert.match(note.body.error, /003_incident_investigation/);
  },

  'database failure is reported, never shown as saved': async () => {
    const { db, id } = await setup();
    db.failure = (name) => (name === 'incident_activity' || name === 'change_incident_status' ? { code: '', message: 'fetch failed' } : null);
    assert.equal((await call('POST', `${id}/status`, { status: 'CONTAINED' })).code, 503);
    assert.equal(db.rows('incidents').find((r) => r.id === id)!.status, 'OPEN');
    assert.equal((await call('POST', `${id}/notes`, { actor, note: 'x', type: 'hypothesis' })).code, 503);
  },

  'notes stay reachable after incidents are merged': async () => {
    const db = new FakeSupabase();
    setSupabaseClientsForTest(db.client);
    const PIVOT = '192.168.1.50';
    const a = (await observe([alert(0, ATTACKER, SERVER, 'ET SCAN Nmap Port Scan', 1)])).incidents[0].id;
    const b = (await observe([alert(10, PIVOT, '198.51.100.7', 'ET MALWARE CnC Beacon', 2)])).incidents[0].id;
    assert.notEqual(a, b);
    for (const id of [a, b]) await call('POST', `${id}/notes`, { actor, note: `note on ${id}`, type: 'hypothesis' });
    // The scanned server attacks the machine that is beaconing, which links the two.
    await observe([alert(5, ATTACKER, SERVER, 'ET WEB_SERVER SQL Injection Attempt', 3), alert(8, SERVER, PIVOT, 'ET SCAN Nmap Port Scan', 4)]);
    const open = db.rows('incidents').filter((r) => r.status !== 'RESOLVED');
    assert.equal(open.length, 1, 'incidents were merged');
    const { activity } = (await read(open[0].id)).history;
    assert.deepEqual(activity.filter((x: any) => x.kind === 'note').map((x: any) => x.note).sort(), [`note on ${a}`, `note on ${b}`].sort());
    assert.ok(activity.some((x: any) => x.kind === 'merged' && x.actor === 'CyberOrbit'));
  },
};

const server = http.createServer(vercelApp);
await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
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
server.close();
process.exitCode = failed ? 1 : 0;
