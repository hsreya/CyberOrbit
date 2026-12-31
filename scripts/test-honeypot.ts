import './test-env.ts';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import { PassThrough } from 'node:stream';
import type { ChildProcess } from 'node:child_process';
import vercelApp from '../api/index.ts';
import { setSupabaseClientsForTest } from '../server/db/supabaseAdmin.ts';
import { getHoneypotStatus, launchInUbuntu, saveWaitingForTest, setHoneypotForTest, startHoneypot, stopHoneypot } from '../server/engines/honeypot.ts';
import { rankByFeedback } from '../server/engines/alertFeedback.ts';
import { getInvestigation } from '../server/engines/investigation.ts';
import { getNetworkMap } from '../server/engines/networkMap.ts';
import { getLiveTelemetry } from '../server/engines/telemetry.ts';
import { FakeSupabase } from './fake-supabase.ts';

const DECOY = '172.22.0.3';
const VISITOR = '172.22.0.1';
const wait = (ms = 30) => new Promise((r) => setTimeout(r, ms));

/** Stands in for the program in Ubuntu. */
class FakeDecoys extends EventEmitter {
  stdin = new PassThrough();
  stdout = new PassThrough();
  stderr = new PassThrough();
  exitCode: number | null = null;
  signalCode = null;
  constructor() {
    super();
    this.stdin.on('data', () => undefined).on('end', () => this.exit(0));
  }
  exit(code: number) {
    if (this.exitCode !== null) return;
    this.exitCode = code;
    this.emit('close', code);
  }
  kill() { this.exit(1); }
  async say(...lines: unknown[]) {
    for (const l of lines) this.stdout.write((typeof l === 'string' ? l : JSON.stringify(l)) + '\n');
    await wait();
  }
}
const finding = (kind = 'visit', decoy = 'web', address = VISITOR) => ({ type: 'finding', kind, decoy, address });

let db: FakeSupabase;
let decoys: FakeDecoys;
async function on() {
  db = new FakeSupabase();
  setSupabaseClientsForTest(db.client);
  decoys = new FakeDecoys();
  setHoneypotForTest(async () => decoys as unknown as ChildProcess);
  const starting = startHoneypot();
  await decoys.say({ type: 'ready', address: DECOY });
  assert.deepEqual(await starting, { started: true });
}

const tests: Record<string, () => Promise<void>> = {
  'it is off, and refuses to start without Ubuntu': async () => {
    setHoneypotForTest(null);
    assert.deepEqual([getHoneypotStatus().state, getHoneypotStatus().available], ['off', false]);
    assert.equal((await startHoneypot()).started, false);
  },

  'a visit becomes an honest alert, an incident and a line on the map': async () => {
    await on();
    await decoys.say(finding());
    const [a] = db.rows('anomalies');
    assert.deepEqual([a.source_type, a.severity, a.event, a.ip, a.asset, a.dest_port, a.status, a.suricata_event_id],
      ['honeypot', 'MEDIUM', 'Honeypot visited: fake admin page', VISITOR, DECOY, 8080, 'UNREVIEWED', null]);
    assert.match(a.payload_snippet, /not proof of an attack/);
    const [incident] = db.rows('incidents');
    assert.deepEqual(incident.mitre_techniques, [], 'one visit supports no technique');
    assert.equal((await getInvestigation(incident.id)).evidence[0].origin, 'honeypot');
    const map = await getNetworkMap(1);
    assert.deepEqual([map.alerts[0].from, map.alerts[0].to], [VISITOR, DECOY]);
    assert.equal((await getLiveTelemetry()).telemetry!.totals.unreviewedAlerts, 1);
    assert.deepEqual([getHoneypotStatus().alertsSaved, getHoneypotStatus().alertsWaiting], [1, 0]);
  },

  'visit, login and guessing join one incident; only guessing names a technique': async () => {
    await on();
    await decoys.say(finding(), finding('login'));
    assert.deepEqual(db.rows('incidents')[0].mitre_techniques, []);
    await decoys.say(finding('guessing'));
    assert.deepEqual(db.rows('anomalies').map((a) => a.severity), ['MEDIUM', 'HIGH', 'HIGH']);
    assert.equal(db.rows('incidents').length, 1);
    assert.deepEqual(db.rows('incidents')[0].mitre_techniques.map((t: any) => t.techniqueId), ['T1110']);
  },

  'reports that make no sense are ignored': async () => {
    await on();
    await decoys.say('not json', 'null', '[]', '{"type":"finding"}', finding('constructor'), finding('visit', '__proto__'), finding('visit', 'web', '<script>'),
      { type: 'visits', total: 'many' }, 'x'.repeat(100_000), { type: 'visits', total: 4 });
    assert.equal(db.rows('anomalies').length, 0);
    assert.equal(getHoneypotStatus().visits, 4);
    assert.equal(getHoneypotStatus().state, 'on');
  },

  'a flood of visitors cannot flood the alerts': async () => {
    await on();
    await decoys.say(...Array.from({ length: 100 }, (_, i) => finding('visit', 'web', `172.22.0.${i + 10}`)));
    await wait(200);
    assert.equal(db.rows('anomalies').length, 30);
    assert.equal(getHoneypotStatus().alertsSkipped, 70);
  },

  'without migration 008 the alert waits and the reason is shown': async () => {
    await on();
    db.failure = (table, op) => (table === 'anomalies' && op === 'upsert' ? { code: '23514', message: 'violates check constraint' } : null);
    await decoys.say(finding());
    assert.equal(getHoneypotStatus().alertsWaiting, 1);
    assert.match(getHoneypotStatus().saveError!, /008_honeypot\.sql/);
    db.failure = null;
    await saveWaitingForTest();
    assert.deepEqual([db.rows('anomalies').length, getHoneypotStatus().alertsWaiting, getHoneypotStatus().saveError], [1, 0, null]);
  },

  'a failed incident is tried again without a second alert': async () => {
    await on();
    db.failure = (table, op) => (table === 'incidents' && op === 'upsert' ? { code: '08006', message: 'connection lost' } : null);
    await decoys.say(finding());
    assert.deepEqual([db.rows('anomalies').length, getHoneypotStatus().alertsWaiting], [1, 1]);
    db.failure = null;
    await saveWaitingForTest();
    assert.deepEqual([db.rows('anomalies').length, db.rows('incidents').length], [1, 1]);
  },

  'an earlier false alarm never moves a honeypot alert down': async () => {
    await on();
    db.add('anomalies', { id: 'hny-old', event: 'E', ip: VISITOR, status: 'DISMISSED', source_type: 'honeypot', observed_at: new Date().toISOString() });
    db.add('anomalies', { id: 'eve-old', event: 'S', ip: VISITOR, status: 'DISMISSED', source_type: 'suricata_eve', observed_at: new Date().toISOString() });
    const fresh = { ip: VISITOR, severity: 'MEDIUM', status: 'UNREVIEWED' };
    const ranked = await rankByFeedback([{ ...fresh, id: 'eve-new', event: 'S', sourceType: 'suricata_eve' }, { ...fresh, id: 'hny-new', event: 'E', sourceType: 'honeypot' }]);
    assert.deepEqual(ranked.map((a) => [a.id, a.feedback?.lowered]), [['hny-new', undefined], ['eve-new', true]]);
  },

  'stop closes the input, which ends the decoys': async () => {
    await on();
    assert.equal((await startHoneypot()).started, false, 'never two at once');
    assert.deepEqual(await stopHoneypot(), { stopped: true });
    assert.equal(decoys.exitCode, 0);
    assert.deepEqual([getHoneypotStatus().state, getHoneypotStatus().address, getHoneypotStatus().error], ['off', null, null]);
    assert.equal((await stopHoneypot()).stopped, false);
  },

  'a crash and a refused start are shown, never hidden': async () => {
    await on();
    decoys.exit(1);
    assert.deepEqual([getHoneypotStatus().state, /ended by itself/.test(getHoneypotStatus().error!)], ['off', true]);
    const again = new FakeDecoys();
    setHoneypotForTest(async () => again as unknown as ChildProcess);
    const starting = startHoneypot();
    await again.say({ type: 'error', message: 'Port 8080 in Ubuntu is already in use.' });
    assert.deepEqual(await starting, { started: false, reason: 'Port 8080 in Ubuntu is already in use.' });
    assert.equal(getHoneypotStatus().state, 'off');
  },

  'the sandbox shares no folder except programs and the decoy file': async () => {
    const source = fs.readFileSync('server/engines/honeypot.ts', 'utf8');
    const shared = [...source.matchAll(/'--(?:ro-)?bind', '([^']+)'/g)].map((m) => m[1]);
    assert.deepEqual(shared, ['/usr', 'decoy.py']);
    assert.match(source, /'--unshare-all', '--share-net', '--die-with-parent', '--new-session', '--cap-drop', 'ALL', '--clearenv'/);
    assert.equal(typeof launchInUbuntu, 'function');
  },

  'every route needs the access token': async () => {
    await on();
    const server = http.createServer(vercelApp as any).listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    const url = `http://127.0.0.1:${(server.address() as any).port}/api`;
    const headers = { Authorization: `Bearer ${process.env.CYBERORBIT_API_TOKEN}` };
    try {
      for (const [path, method] of [['honeypot', 'GET'], ['honeypot/start', 'POST'], ['honeypot/stop', 'POST']]) {
        assert.equal((await fetch(`${url}/${path}`, { method })).status, 401, path);
      }
      assert.equal(getHoneypotStatus().state, 'on');
      assert.equal((await fetch(`${url}/honeypot/start`, { method: 'POST', headers })).status, 409);
      await decoys.say(finding());
      const list = (await (await fetch(`${url}/anomalies?source=live`, { headers })).json()) as any;
      assert.equal(list.anomalies[0].sourceType, 'honeypot');
      const stopped = await fetch(`${url}/honeypot/stop`, { method: 'POST', headers });
      assert.deepEqual([stopped.status, ((await stopped.json()) as any).state], [200, 'off']);
    } finally {
      server.close();
    }
  },
};

let failed = 0;
const quiet = console.error;
for (const [name, run] of Object.entries(tests)) {
  try {
    console.error = () => undefined; // expected save problems
    await run();
    console.log(`PASS ${name}`);
  } catch (err) {
    failed += 1;
    console.log(`FAIL ${name}\n`, err);
  } finally {
    console.error = quiet;
    setHoneypotForTest(null);
  }
}
console.log(`${Object.keys(tests).length - failed}/${Object.keys(tests).length} honeypot tests passed`);
process.exit(failed ? 1 : 0);
