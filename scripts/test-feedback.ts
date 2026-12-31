import './test-env.ts';
import assert from 'node:assert/strict';
import http from 'node:http';
import vercelApp from '../api/index.ts';
import { setSupabaseClientsForTest } from '../server/db/supabaseAdmin.ts';
import { FakeSupabase } from './fake-supabase.ts';

const APT = 'ET INFO GNU/Linux APT User-Agent Outbound';
const ROOT = 'GPL ATTACK_RESPONSE id check returned root';
const PC = '172.22.0.3';
let minute = 0;
const alert = (id: string, event = APT, ip = PC, extra: object = {}) => {
  minute += 1;
  return { id, event, ip, asset: ip, severity: 'MEDIUM', status: 'UNREVIEWED', source_type: 'suricata_eve', observed_at: new Date(Date.UTC(2026, 0, 1, 0, minute)).toISOString(), ...extra };
};
function setup(...rows: object[]) {
  const db = new FakeSupabase();
  db.rows('anomalies').push(...(rows as any[]));
  setSupabaseClientsForTest(db.client);
  return db;
}
let base = '';
const auth = { Authorization: `Bearer ${process.env.CYBERORBIT_API_TOKEN}`, 'Content-Type': 'application/json' };
const get = async (path: string) => (await fetch(`${base}${path}`, { headers: auth })).json();
const list = async () => (await get('/anomalies')).anomalies as any[];
const ids = async () => (await list()).map((a) => a.id);
async function mark(id: string, body: object) {
  const res = await fetch(`${base}/anomalies/${id}/feedback`, { method: 'POST', headers: auth, body: JSON.stringify({ actor: 'Test Analyst', note: 'normal update', expected: 'UNREVIEWED', ...body }) });
  return { code: res.status, body: await res.json() };
}

const tests: Record<string, () => Promise<void>> = {
  'one false alarm moves similar alerts down, but keeps every alert': async () => {
    const db = setup(alert('root', ROOT), alert('apt1'), alert('apt2'), alert('apt3'));
    assert.deepEqual(await ids(), ['apt3', 'apt2', 'apt1', 'root']);
    const before = structuredClone(db.rows('anomalies'));
    assert.deepEqual((await mark('apt1', { verdict: 'false_alarm' })).body, { saved: true, status: 'DISMISSED', changed: 1 });
    const now = await list();
    assert.deepEqual(now.map((a) => a.id), ['root', 'apt3', 'apt2', 'apt1']);
    assert.deepEqual(now[1].feedback, { falseAlarms: 1, real: 0, lowered: true });
    assert.equal(now[0].feedback, undefined);
    for (const [i, r] of db.rows('anomalies').entries()) assert.deepEqual({ ...r, status: '' }, { ...before[i], status: '' }, 'only the status changes');
  },

  'the same alert from another address is not affected': async () => {
    setup(alert('other', APT, '172.22.0.9'), alert('a1'), alert('a2'));
    await mark('a1', { verdict: 'false_alarm' });
    assert.deepEqual(await ids(), ['other', 'a2', 'a1']);
  },

  'one real threat cancels the lowering': async () => {
    setup(alert('a1'), alert('a2'), alert('a3'));
    await mark('a1', { verdict: 'false_alarm' });
    await mark('a2', { verdict: 'real', note: '' });
    const a3 = (await list()).find((a) => a.id === 'a3');
    assert.deepEqual(a3.feedback, { falseAlarms: 1, real: 1, lowered: false });
    assert.equal((await ids())[0], 'a3');
  },

  'critical alerts and own detectors are never moved down': async () => {
    const own = 'Possible beaconing to an outside address';
    setup(alert('c1'), alert('bcn-1', own), alert('beh-1', 'Unusual network behavior'), alert('x', ROOT), alert('c2', APT, PC, { severity: 'CRITICAL' }), alert('bcn-2', own), alert('beh-2', 'Unusual network behavior'));
    for (const id of ['c1', 'bcn-1', 'beh-1']) assert.equal((await mark(id, { verdict: 'false_alarm', similar: true })).code, 200);
    const now = await list();
    assert.equal(now.find((a) => a.id === 'bcn-2').status, 'UNREVIEWED', 'own detectors are marked one by one');
    assert.equal(now.some((a) => a.feedback?.lowered), false);
    assert.deepEqual(now.slice(0, 3).map((a) => a.id), ['beh-2', 'bcn-2', 'x']);
  },

  'similar alerts can be marked and undone together': async () => {
    const db = setup(alert('real', APT, PC, { status: 'CONFIRMED' }), alert('sim', APT, PC, { source_type: 'simulated' }), alert('root', ROOT), alert('a1'), alert('a2'), alert('a3'));
    assert.equal((await mark('a2', { verdict: 'false_alarm', similar: true })).body.changed, 3);
    const status = () => Object.fromEntries(db.rows('anomalies').map((r) => [r.id, r.status]));
    assert.deepEqual(status(), { real: 'CONFIRMED', sim: 'UNREVIEWED', root: 'UNREVIEWED', a1: 'DISMISSED', a2: 'DISMISSED', a3: 'DISMISSED' });
    const { recent, scores, available } = await get('/alert-feedback');
    assert.equal(available, true);
    assert.deepEqual([recent.length, recent[0].alerts, recent[0].actor, recent[0].note], [1, 3, 'Test Analyst', 'normal update']);
    assert.deepEqual(scores, [{ event: APT, falseAlarms: 3, real: 1 }]);
    assert.equal((await mark('a1', { verdict: 'undone', expected: 'DISMISSED', similar: true, note: '' })).body.changed, 3);
    assert.equal(status().a3, 'UNREVIEWED');
    assert.equal(db.rows('alert_feedback').length, 6, 'the history keeps both steps');
  },

  'a large group marked together does not push out older feedback or open alerts': async () => {
    const flood = Array.from({ length: 1200 }, (_, i) => alert(`f${i}`, 'flood', '172.22.0.1'));
    minute = 0;
    const db = setup(alert('old', APT, PC, { status: 'DISMISSED' }), alert('open', APT), alert('root', ROOT), ...flood);
    db.rows('alert_feedback').push({ id: '0', alert_id: 'old', event: APT, ip: PC, verdict: 'false_alarm', similar_to: null, actor: 'A', note: 'n', created_at: '2020-01-01T00:00:00.000Z' });
    assert.equal((await mark('f0', { verdict: 'false_alarm', similar: true })).body.changed, 1200);
    const now = (await get('/anomalies?source=live')).anomalies as any[];
    assert.deepEqual([now.length, now[0].id], [102, 'root'], '100 newest and both open ones, each once');
    assert.deepEqual(now.find((a) => a.id === 'open').feedback, { falseAlarms: 1, real: 0, lowered: true });
    const { scores, recent } = await get('/alert-feedback');
    assert.deepEqual(scores.map((s: any) => s.falseAlarms), [1200, 1]);
    assert.deepEqual(recent.map((r: any) => r.alerts), [1200, 1]);
  },

  'incomplete, outdated and unauthorised answers are refused': async () => {
    const db = setup(alert('a1'));
    const bad: Array<[number, string, object]> = [
      [400, 'a1', { verdict: 'delete' }],
      [400, 'a1', { verdict: 'false_alarm', note: ' ' }],
      [400, 'a1', { verdict: 'false_alarm', actor: '' }],
      [400, 'a1', { verdict: 'false_alarm', expected: 'x' }],
      [409, 'a1', { verdict: 'false_alarm', expected: 'CONFIRMED' }],
      [409, 'a1', { verdict: 'undone' }],
      [404, 'nope', { verdict: 'real' }],
    ];
    for (const [code, id, body] of bad) assert.equal((await mark(id, body)).code, code, JSON.stringify(body));
    for (const [method, path] of [['POST', '/anomalies/a1/feedback'], ['GET', '/alert-feedback']]) assert.equal((await fetch(base + path, { method })).status, 401);
    assert.equal(db.rows('anomalies')[0].status, 'UNREVIEWED');
    assert.equal(db.rows('alert_feedback').length, 0);
  },

  'missing SQL and read errors never hide alerts': async () => {
    const db = setup(alert('a1'), alert('a2', APT, PC, { status: 'DISMISSED' }));
    db.failure = (table) => (table === 'save_alert_feedback' ? { code: 'PGRST202', message: 'missing' } : table === 'alert_feedback' ? { code: 'PGRST205', message: 'missing' } : null);
    const res = await mark('a1', { verdict: 'false_alarm' });
    assert.deepEqual([res.code, /006_alert_feedback\.sql/.test(res.body.error)], [503, true]);
    const overview = await get('/alert-feedback');
    assert.deepEqual([overview.available, overview.scores.length], [false, 1]);
    let reads = 0;
    db.failure = (table) => (table === 'anomalies' && ++reads === 2 ? { code: '', message: 'down' } : null);
    assert.deepEqual(await ids(), ['a2', 'a1'], 'time order');
  },
};

const server = http.createServer(vercelApp);
await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
base = `http://127.0.0.1:${(server.address() as { port: number }).port}/api`;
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
