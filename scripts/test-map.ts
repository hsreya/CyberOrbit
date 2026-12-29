import './test-env.ts';
import assert from 'node:assert/strict';
import { setSupabaseClientsForTest } from '../server/db/supabaseAdmin.ts';
import { getNetworkMap, isAnnouncement, labelDevices } from '../server/engines/networkMap.ts';
import { FakeSupabase } from './fake-supabase.ts';

const LAPTOP = '192.168.1.20';
const SERVER = '192.168.1.10';
const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();
let id = 0;

function setup() {
  const db = new FakeSupabase();
  setSupabaseClientsForTest(db.client);
  const flow = (source_ip: string, dest_ip: string, dest_port: number, extra = {}) =>
    db.rows('network_flows').push({ id: `f${id++}`, source_ip, source_port: 40000, dest_ip, dest_port, protocol: 'TCP', bytes: 100, source_type: 'suricata_eve', recorded_at: ago(5), ...extra });
  const name = (dest_ip: string, sni: unknown) =>
    db.rows('suricata_events').push({ id: `n${id++}`, event_type: 'tls', dest_ip, raw_eve: { tls: { sni } }, origin_type: 'suricata_eve', event_timestamp: ago(5) });
  const alert = (src_ip: string, dest_ip: string, status: string, extra = {}) => {
    const key = `eve-${id++}`;
    db.rows('suricata_events').push({ id: key, event_type: 'alert', src_ip, dest_ip, origin_type: 'suricata_eve', event_timestamp: ago(5) });
    // The asset is our own side, also when it is the sender. The map must not rely on it.
    db.rows('anomalies').push({ id: key, event: 'Test', ip: src_ip, asset: src_ip, severity: 'HIGH', status, source_type: 'suricata_eve', observed_at: ago(5), ...extra });
  };
  return { db, flow, name, alert };
}

const tests: Record<string, () => Promise<void>> = {
  'both directions share one line, and servers are grouped by evidence': async () => {
    const { flow, name } = setup();
    flow(LAPTOP, SERVER, 445);
    flow(SERVER, LAPTOP, 445);
    flow(LAPTOP, '8.8.4.4', 123);
    flow('8.8.4.4', LAPTOP, 50000, { source_port: 123 });
    flow(LAPTOP, '9.9.9.1', 443);
    flow(LAPTOP, '9.9.9.2', 443);
    flow(LAPTOP, '9.9.9.3', 80);
    name('9.9.9.1', 'www.example.co.uk');
    name('9.9.9.3', 'archive.ubuntu.com');
    const map = await getNetworkMap(24);
    assert.deepEqual(map.groups.map((g) => g.id).sort(), ['clock', 'domain:example.co.uk', 'unknown', 'updates']);
    const local = map.links.filter((l) => l.to === LAPTOP || l.to === SERVER);
    assert.deepEqual(local.map((l) => [l.connections, l.bytes]), [[2, 200]]);
    const clock = map.groups.find((g) => g.id === 'clock')!.servers[0];
    assert.deepEqual([clock.connections, clock.incoming, clock.ports], [2, 1, [123]]);
  },

  'announcements are kept apart and never become computers': async () => {
    const { flow } = setup();
    for (const to of ['239.255.255.250', '224.0.0.251', '192.168.1.255', 'ff02:0000:0000:0000:0000:0000:0000:0001']) flow(LAPTOP, to, 1900);
    const map = await getNetworkMap(24);
    assert.deepEqual([map.devices.length, map.groups.length, map.links.length], [0, 0, 0]);
    assert.deepEqual(map.announcements.map((a) => [a.address, a.connections]), [[LAPTOP, 4]]);
    assert.equal(isAnnouncement('91.189.91.81'), false);
  },

  'only open alerts are marked, and they show both real ends': async () => {
    const { flow, alert } = setup();
    flow(LAPTOP, '9.9.9.1', 443);
    alert(LAPTOP, '9.9.9.1', 'UNREVIEWED');
    alert(LAPTOP, '9.9.9.1', 'DISMISSED');
    const map = await getNetworkMap(24);
    assert.deepEqual([map.links[0].openAlerts, map.links[0].closedAlerts], [1, 1]);
    assert.deepEqual([map.devices[0].openAlerts, map.groups[0].openAlerts], [1, 1]);
    assert.deepEqual(map.alerts.map((a) => [a.to, a.status]), [['9.9.9.1', 'UNREVIEWED'], ['9.9.9.1', 'DISMISSED']]);
  },

  'an alert without a stored connection still appears': async () => {
    const { db } = setup();
    db.rows('anomalies').push({ id: 'beh-1', event: 'Unusual', ip: LAPTOP, asset: SERVER, severity: 'MEDIUM', status: 'CONFIRMED', source_type: 'suricata_eve', observed_at: ago(5) });
    const map = await getNetworkMap(24);
    assert.deepEqual(map.links.map((l) => [l.connections, l.openAlerts]), [[0, 1]]);
  },

  'the time choice, simulated data and wrong values': async () => {
    const { flow } = setup();
    flow(LAPTOP, SERVER, 1);
    flow(LAPTOP, SERVER, 2, { recorded_at: ago(300) });
    flow(LAPTOP, SERVER, 3, { recorded_at: ago(3000) });
    flow(LAPTOP, SERVER, 4, { source_type: 'simulated' });
    const count = async (h: unknown) => (await getNetworkMap(h)).links[0].connections;
    assert.deepEqual([await count('1'), await count('24'), await count('168'), await count('999999')], [1, 2, 3, 2]);
  },

  'odd names from traffic are not shown': async () => {
    const { flow, name } = setup();
    flow(LAPTOP, '9.9.9.1', 443);
    for (const bad of ['<img src=x>.com', 'a b.com', { x: 1 }, 'x'.repeat(300) + '.com', '10.0.0.1']) name('9.9.9.1', bad);
    assert.deepEqual((await getNetworkMap(24)).groups.map((g) => [g.id, g.servers[0].names]), [['unknown', []]]);
  },

  'many names are folded, and groups with open alerts stay visible': async () => {
    const { flow, name, alert } = setup();
    for (let i = 1; i <= 12; i += 1) {
      const ip = `9.9.9.${i}`;
      for (let n = 0; n < 20 - i; n += 1) flow(LAPTOP, ip, 443);
      name(ip, `www.site${i}.com`);
    }
    alert(LAPTOP, '9.9.9.12', 'UNREVIEWED');
    const map = await getNetworkMap(24);
    assert.equal(map.groups.length, 7);
    assert.equal(map.groups[0].label, 'site12.com');
    assert.equal(map.groups.at(-1)!.label, 'Other names');
    assert.equal(map.groups.reduce((n, g) => n + g.servers.length, 0), 12);
  },

  'more than one page of connections is read': async () => {
    const { flow } = setup();
    for (let i = 0; i < 2300; i += 1) flow(LAPTOP, SERVER, 80);
    const map = await getNetworkMap(24);
    assert.deepEqual([map.links[0].connections, map.truncated], [2300, false]);
  },

  'only our own machines get a name': async () => {
    const nic = { 'vEthernet (WSL)': [{ address: '172.22.0.1', cidr: '172.22.0.1/20', family: 'IPv4' }, { address: 'fe80::a48d:1', cidr: 'fe80::a48d:1/64', family: 'IPv6' }] } as any;
    const labels = labelDevices(['172.22.0.1', '172.22.0.3', '172.22.16.3', '192.168.1.5'], nic, 'Ubuntu');
    assert.match(labels.get('172.22.0.1')!, /^This computer/);
    assert.deepEqual([labels.get('172.22.0.3'), labels.size], ['Ubuntu (WSL)', 2]);
    const full = 'fe80:0000:0000:0000:0000:0000:a48d:0001';
    assert.match(labelDevices([full], nic, 'Ubuntu').get(full)!, /^This computer/);
  },

  'a database error is reported, not shown as an empty network': async () => {
    const { db } = setup();
    db.failure = (table) => (table === 'network_flows' ? { code: 'X', message: 'down' } : null);
    await assert.rejects(getNetworkMap(24), /down/);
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
