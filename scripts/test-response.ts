import './test-env.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import vercelApp from '../api/index.ts';
import { setSupabaseClientsForTest } from '../server/db/supabaseAdmin.ts';
import { correlateIntoIncidents } from '../server/engines/incidentStore.ts';
import { ingestSuricataEvePayload } from '../server/engines/suricataIngestor.ts';
import { FakeSupabase } from './fake-supabase.ts';

const START = Date.now() - 30 * 60_000;
const SERVER = '192.168.1.10';
const PC = '192.168.1.20';
const ATTACKER = '203.0.113.9';
const at = (minute: number) => new Date(START + minute * 60_000).toISOString();
const base = (minute: number, src: string, dst: string, id: number) => ({
  timestamp: at(minute), flow_id: id, src_ip: src, src_port: 40000, dest_ip: dst, dest_port: 443, proto: 'TCP',
});
const alert = (minute: number, src: string, dst: string, signature: string, id = 1) => ({
  ...base(minute, src, dst, id), event_type: 'alert', alert: { signature, signature_id: 7, category: 'Misc activity', severity: 2, action: 'allowed' },
});
const flow = (minute: number, src: string, dst: string, id: number) => ({
  ...base(minute, src, dst, id), event_type: 'flow',
  flow: { pkts_toserver: 5, pkts_toclient: 4, bytes_toserver: 500, bytes_toclient: 900, start: at(minute), end: at(minute), state: 'closed' },
});

async function setup(events: object[]) {
  delete process.env.RESPONSE_PROTECTED_IPS;
  const db = new FakeSupabase();
  setSupabaseClientsForTest(db.client);
  const { anomalies } = await ingestSuricataEvePayload({ events });
  const { incidents } = await correlateIntoIncidents(anomalies);
  assert.equal(incidents.length, 1);
  return { db, id: incidents[0].id };
}
const webAttack = () =>
  setup([
    alert(0, ATTACKER, SERVER, 'ET WEB_SERVER SQL Injection Attempt'),
    flow(1, ATTACKER, SERVER, 1), flow(2, ATTACKER, SERVER, 2), flow(3, PC, ATTACKER, 3),
    flow(4, PC, '198.51.100.7', 4), // unrelated
  ]);

let url = '';
async function call(method: string, path: string, body?: unknown, token: string | null = process.env.CYBERORBIT_API_TOKEN!) {
  const res = await fetch(`${url}/api/incidents/${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { code: res.status, body: await res.json() };
}
const plan = async (id: string) => (await call('GET', `${id}/response`)).body;
const find = async (id: string, key: string) => (await plan(id)).suggestions.find((s: any) => s.key === key);
const decide = (id: string, body: object) => call('POST', `${id}/response`, { actor: 'Test Analyst', note: 'because', ...body });
const BLOCK = `block_address|${ATTACKER}`;
const decisions = (db: FakeSupabase) => db.rows('incident_activity').filter((r) => r.kind === 'response');

const tests: Record<string, () => Promise<void>> = {
  'reading and deciding need the token': async () => {
    const { db, id } = await webAttack();
    assert.equal((await call('GET', `${id}/response`, undefined, null)).code, 401);
    assert.equal((await call('POST', `${id}/response`, { key: BLOCK, decision: 'approved', minutes: 60 }, null)).code, 401);
    assert.equal(decisions(db).length, 0);
    assert.equal((await call('GET', 'inc-missing/response')).code, 404);
  },

  'suggestions follow the evidence and show the measured effect': async () => {
    const { id } = await webAttack();
    const { suggestions } = await plan(id);
    assert.deepEqual(suggestions.map((s: any) => s.key), [BLOCK, 'manual_step|update_software']);
    const [block, manual] = suggestions;
    assert.equal(block.simulated, true);
    assert.equal(block.impact.connections, 3, 'both directions, without the unrelated one');
    assert.deepEqual(block.impact.peers.map((p: any) => p.address).sort(), [SERVER, PC]);
    assert.match(block.commands.undo, /Remove-NetFirewallRule/);
    assert.match(manual.why, /T1190/);
    assert.deepEqual([manual.simulated, manual.commands], [false, null]);
  },

  'own computers are isolated, never blocked': async () => {
    const { id } = await setup([alert(0, PC, SERVER, 'ET SCAN Nmap Port Scan')]);
    const keys = (await plan(id)).suggestions.map((s: any) => s.key);
    assert.deepEqual(keys, [`isolate_computer|${PC}`, 'manual_step|close_services']);
  },

  'approve, measure, end: each step is recorded and labelled as a simulation': async () => {
    const { db, id } = await webAttack();
    assert.equal((await decide(id, { key: BLOCK, decision: 'approved', minutes: 60 })).code, 200);
    decisions(db)[0].created_at = at(2.5); // approved between the second and third connection
    const active = await find(id, BLOCK);
    assert.deepEqual([active.state, active.soFar.connections, active.decision.actor], ['active', 1, 'Test Analyst']);
    assert.equal((await decide(id, { key: BLOCK, decision: 'approved', minutes: 60 })).code, 409, 'no double approval');
    assert.equal((await decide(id, { key: BLOCK, decision: 'ended' })).code, 200);
    decisions(db)[1].created_at = at(10); // the fake database stamps rows with old dates
    assert.equal((await decide(id, { key: BLOCK, decision: 'ended' })).code, 409);
    assert.equal((await find(id, BLOCK)).state, 'ended');
    assert.deepEqual(decisions(db).map((r) => [r.details.decision, r.details.simulated]), [['approved', true], ['ended', true]]);
    assert.equal(db.rows('incidents')[0].status, 'OPEN', 'a simulation never marks an incident as contained');
  },

  'an approval runs out by itself': async () => {
    const { db, id } = await webAttack();
    await decide(id, { key: BLOCK, decision: 'approved', minutes: 60 });
    decisions(db)[0].details.until = at(5);
    assert.equal((await find(id, BLOCK)).state, 'expired');
    assert.equal((await decide(id, { key: BLOCK, decision: 'approved', minutes: 1440 })).code, 200);
  },

  'invalid or unsupported decisions are refused': async () => {
    const { db, id } = await webAttack();
    const bad: Array<[number, object]> = [
      [409, { key: 'block_address|8.8.8.8', decision: 'approved', minutes: 60 }],
      [409, { key: `block_address|${SERVER}`, decision: 'approved', minutes: 60 }],
      [409, { decision: 'approved', minutes: 60 }],
      [409, { key: BLOCK, decision: 'done' }],
      [409, { key: 'manual_step|update_software', decision: 'approved', minutes: 60 }],
      [400, { key: BLOCK, decision: 'execute' }],
      [400, { key: BLOCK, decision: 'approved' }],
      [400, { key: BLOCK, decision: 'approved', minutes: 999999 }],
      [400, { key: BLOCK, decision: 'approved', minutes: 60, note: ' ' }],
      [400, { key: BLOCK, decision: 'approved', minutes: 60, actor: '' }],
    ];
    for (const [code, body] of bad) assert.equal((await decide(id, body)).code, code, JSON.stringify(body));
    assert.equal(decisions(db).length, 0);
  },

  'protected addresses cannot be approved': async () => {
    const { db, id } = await webAttack();
    process.env.RESPONSE_PROTECTED_IPS = `192.168.1.1, ${ATTACKER}`;
    assert.match((await find(id, BLOCK)).refused, /protected list/);
    assert.equal((await decide(id, { key: BLOCK, decision: 'approved', minutes: 60 })).code, 403);
    assert.equal(decisions(db).length, 0);
  },

  'analyst decisions change the suggestions': async () => {
    const { db, id } = await webAttack();
    await call('POST', `${id}/techniques`, { actor: 'A', note: 'no', techniqueId: 'T1190', tactic: 'Initial Access', decision: 'rejected' });
    assert.deepEqual((await plan(id)).suggestions.map((s: any) => s.key), [BLOCK]);
    await decide(id, { key: BLOCK, decision: 'approved', minutes: 60 });
    await call('POST', `${id}/status`, { actor: 'A', note: 'scanner test', status: 'RESOLVED', outcome: 'false_alarm' });
    const closed = await plan(id);
    assert.deepEqual(closed.suggestions.map((s: any) => [s.key, s.state]), [[BLOCK, 'active']], 'a running simulation can still be ended');
    assert.equal((await decide(id, { key: BLOCK, decision: 'ended' })).code, 200);
    const after = await plan(id);
    assert.equal(after.suggestions.length, 0);
    assert.match(after.reason, /false alarm/);
    assert.equal(decisions(db).length, 2);
  },

  'alerts marked not relevant suggest nothing': async () => {
    const { db, id } = await webAttack();
    const eventId = db.rows('anomalies')[0].id;
    await call('POST', `${id}/evidence`, { actor: 'A', note: 'test traffic', eventId, mark: 'not_relevant' });
    assert.deepEqual((await plan(id)).suggestions, []);
  },

  'manual step is recorded as done by a person': async () => {
    const { db, id } = await webAttack();
    assert.equal((await decide(id, { key: 'manual_step|update_software', decision: 'done' })).code, 200);
    assert.equal((await find(id, 'manual_step|update_software')).state, 'done');
    assert.equal(decisions(db)[0].details.simulated, false);
  },

  'warnings name the websites and the reputation': async () => {
    const { db, id } = await setup([
      alert(0, PC, ATTACKER, 'ET WEB_SERVER SQL Injection Attempt'),
      { ...base(1, PC, ATTACKER, 5), event_type: 'tls', tls: { sni: 'shop.example.com' } },
    ]);
    const text = async () => (await find(id, BLOCK)).warnings.join(' ');
    assert.match(await text(), /shop\.example\.com.*not been looked up/);
    db.rows('threat_intel_cache').push({ indicator: ATTACKER, provider: 'abuseipdb', verdict: 'malicious' });
    assert.match(await text(), /Flagged by abuseipdb/);
  },

  'missing SQL and a failed save are reported, never hidden': async () => {
    const { db, id } = await webAttack();
    const refuse = (code: string) => (table: string, op: string) => (table === 'incident_activity' && op === 'insert' ? { code, message: 'violates check constraint' } : null);
    db.failure = refuse('23514');
    const missing = await decide(id, { key: BLOCK, decision: 'approved', minutes: 60 });
    assert.equal(missing.code, 503);
    assert.match(missing.body.error, /004_response_actions\.sql/);
    db.failure = refuse('');
    assert.equal((await decide(id, { key: BLOCK, decision: 'approved', minutes: 60 })).code, 503);
    db.failure = null;
    assert.equal((await find(id, BLOCK)).state, 'suggested');
  },

  'the engine cannot run anything': async () => {
    const code = fs.readFileSync(new URL('../server/engines/response.ts', import.meta.url), 'utf8');
    assert.doesNotMatch(code, /child_process|spawn|exec\(|fetch\(|node:fs/);
  },
};

const server = http.createServer(vercelApp);
await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
url = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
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
await new Promise<void>((r) => server.close(() => r()));
process.exitCode = failed ? 1 : 0;
