import './test-env.ts';
import assert from 'node:assert/strict';
import http from 'node:http';
import vercelApp from '../api/index.ts';
import { setSupabaseClientsForTest } from '../server/db/supabaseAdmin.ts';
import { parseIndicator } from '../server/engines/indicator.ts';
import {
  CACHE_TTL_MS,
  getThreatProviderStatus,
  listObservedIndicators,
  lookupIndicator,
  resetThreatIntelForTest,
} from '../server/engines/threatIntel.ts';
import { FakeSupabase } from './fake-supabase.ts';

// Outside requests are answered here, so tests never spend quota or send anything out.
type Reply = { status?: number; body?: unknown; headers?: Record<string, string>; fail?: 'network' | 'timeout' };
let replies: Record<string, Reply>;
let calls: Array<{ url: string; init: RequestInit }>;
const realFetch = globalThis.fetch;
globalThis.fetch = (async (input: any, init: RequestInit = {}) => {
  const url = String(input);
  if (url.startsWith('http://127.0.0.1')) return realFetch(input, init);
  calls.push({ url, init });
  await new Promise((r) => setTimeout(r, 5));
  const match = Object.keys(replies).filter((k) => url.includes(k)).sort((a, b) => b.length - a.length)[0];
  assert.ok(match, `unexpected outside request: ${url}`);
  const { status = 200, body = {}, headers, fail } = replies[match];
  if (fail) throw Object.assign(new Error('secret-abuse-key in a low-level message'), { name: fail === 'timeout' ? 'TimeoutError' : 'TypeError' });
  return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status, headers });
}) as typeof fetch;

const abuse = (score: number, reports = 0): Reply => ({ body: { data: { abuseConfidenceScore: score, totalReports: reports, countryCode: 'DE', isp: 'Example ISP', isWhitelisted: false, isTor: true, lastReportedAt: null } } });
const vt = (malicious: number, suspicious = 0, harmless = 60): Reply => ({ body: { data: { attributes: { last_analysis_stats: { malicious, suspicious, harmless, undetected: 30, timeout: 0 }, last_analysis_date: 1700000000, as_owner: 'Example', reputation: 0 } } } });
const otx = (count: number, validation: object[] = []): Reply => ({ body: { pulse_info: { count, pulses: [{ name: 'Scanner list' }] }, validation, asn: 'AS1 Example' } });

const IP = '185.220.101.42';
function setup(keys = true) {
  resetThreatIntelForTest();
  calls = [];
  replies = { 'abuseipdb.com': abuse(0), 'virustotal.com': vt(0), 'otx.alienvault.com': otx(0) };
  for (const [name, value] of [['ABUSEIPDB_API_KEY', 'secret-abuse-key'], ['VIRUSTOTAL_API_KEY', 'secret-vt-key'], ['OTX_API_KEY', 'secret-otx-key']]) {
    if (keys) process.env[name] = value;
    else delete process.env[name];
  }
  const db = new FakeSupabase();
  setSupabaseClientsForTest(db.client);
  return db;
}
const callsTo = (host: string) => calls.filter((c) => c.url.includes(host)).length;
const by = (r: Awaited<ReturnType<typeof lookupIndicator>>, id: string) => r.report.providers.find((p) => p.provider === id)!;

const tests: Record<string, () => Promise<void>> = {
  'private, reserved and internal values are never accepted': async () => {
    for (const value of ['10.0.0.1', '172.22.0.3', '192.168.1.1', '127.0.0.1', '169.254.1.1', '100.64.0.1', '0.0.0.0', '224.0.0.251', '255.255.255.255', '203.0.113.9', '::1', 'fe80::1', 'fe80::1%eth0', 'fd00::1', '::ffff:10.0.0.1', '2001:db8::1', 'localhost', 'server', 'nas.local', 'db.corp', '3.0.22.172.in-addr.arpa']) {
      const parsed = parseIndicator(value);
      assert.equal(parsed.ok, false, value);
      assert.equal((parsed as any).code, 'NOT_PUBLIC', value);
    }
    for (const value of ['', '   ', 'a b.com', 'http://example.com/x', '999.1.1.1', '1.2.3', 'example.com/../x', '-x.com', 'x..com', 'a'.repeat(300), null, 5, {}, ['8.8.8.8']]) {
      const parsed = parseIndicator(value);
      assert.equal((parsed as any).code, 'INVALID_INDICATOR', String(value));
    }
  },

  'public values are accepted and written one way': async () => {
    const value = (v: string) => { const p = parseIndicator(v); return p.ok && `${p.type}:${p.indicator}`; };
    assert.equal(value(' 8.8.8[.]8 '), 'ip:8.8.8.8');
    assert.equal(value('172.32.0.1'), 'ip:172.32.0.1');
    assert.equal(value('2606:4700:4700:0:0:0:0:1111'), 'ip:2606:4700:4700::1111');
    assert.equal(value('WWW.Example.COM.'), 'domain:www.example.com');
    assert.equal(value('bücher.de'), 'domain:xn--bcher-kva.de');
  },

  'nothing is invented when no source answers': async () => {
    setup();
    for (const host of Object.keys(replies)) replies[host] = { fail: 'network' };
    const { report } = await lookupIndicator(IP, 'ip');
    assert.equal(report.verdict, 'unknown');
    for (const p of report.providers) {
      assert.deepEqual([p.status, p.verdict, p.facts.length, p.checkedAt], ['unavailable', undefined, 0, undefined]);
    }
  },

  'verdict follows each source and its limits': async () => {
    const cases: Array<[Reply, Reply, Reply, string]> = [
      [abuse(100, 900), vt(0), otx(0), 'malicious'],
      [abuse(75), vt(0), otx(0), 'malicious'],
      [abuse(74), vt(0), otx(0), 'suspicious'],
      [abuse(25), vt(0), otx(0), 'suspicious'],
      [abuse(24), vt(0), otx(0), 'not_flagged'],
      [abuse(0), vt(3), otx(0), 'malicious'],
      [abuse(0), vt(2), otx(0), 'suspicious'],
      [abuse(0), vt(0, 1), otx(0), 'suspicious'],
      [abuse(0), vt(0), otx(50), 'suspicious'], // a community mention alone is never "malicious"
      [abuse(0), vt(0), otx(50, [{ source: 'whitelist', message: 'Whitelisted' }]), 'not_flagged'],
    ];
    for (const [a, v, o, expected] of cases) {
      setup();
      replies = { 'abuseipdb.com': a, 'virustotal.com': v, 'otx.alienvault.com': o };
      const { report } = await lookupIndicator(IP, 'ip');
      assert.equal(report.verdict, expected);
      if (expected === 'not_flagged') assert.match(report.reason, /does not prove it is safe/);
    }
  },

  'missing keys are reported and OTX still answers': async () => {
    setup(false);
    replies['otx.alienvault.com'] = otx(2);
    const r = await lookupIndicator(IP, 'ip');
    assert.equal(by(r, 'abuseipdb').status, 'not_configured');
    assert.match(by(r, 'virustotal').summary, /VIRUSTOTAL_API_KEY is not set/);
    assert.equal(r.report.verdict, 'suspicious');
    assert.match(r.report.reason, /1 of 3 sources answered/);
    assert.equal(calls.length, 1);
    assert.equal(new Headers(calls[0].init.headers).has('X-OTX-API-KEY'), false);
  },

  'saved answers survive a restart and expire after a day': async () => {
    const db = setup();
    const first = await lookupIndicator(IP, 'ip');
    assert.deepEqual([calls.length, first.cache.persisted, db.rows('threat_intel_cache').length], [3, true, 3]);
    resetThreatIntelForTest(); // as after a server restart
    const second = await lookupIndicator(IP, 'ip');
    assert.equal(calls.length, 3);
    assert.ok(second.report.providers.every((p) => p.cached && !p.stale));
    assert.equal(by(second, 'otx').checkedAt, by(first, 'otx').checkedAt);
    for (const row of db.rows('threat_intel_cache')) row.checked_at = new Date(Date.now() - CACHE_TTL_MS - 1000).toISOString();
    resetThreatIntelForTest();
    await lookupIndicator(IP, 'ip');
    assert.equal(calls.length, 6);
  },

  'an old answer is marked old when it cannot be renewed': async () => {
    const db = setup();
    replies['abuseipdb.com'] = abuse(90, 5);
    await lookupIndicator(IP, 'ip');
    for (const row of db.rows('threat_intel_cache')) row.checked_at = '2026-01-01T00:00:00.000Z';
    resetThreatIntelForTest();
    replies['abuseipdb.com'] = { fail: 'timeout' };
    const p = by(await lookupIndicator(IP, 'ip'), 'abuseipdb');
    assert.deepEqual([p.verdict, p.stale, p.checkedAt], ['malicious', true, '2026-01-01T00:00:00.000Z']);
    assert.match(p.error!, /did not answer in time.*last known answer/);
  },

  'rate limit pauses only that source for the time it asks': async () => {
    setup();
    replies['abuseipdb.com'] = { status: 429, headers: { 'Retry-After': '120' }, body: {} };
    const first = by(await lookupIndicator(IP, 'ip'), 'abuseipdb');
    assert.equal(first.status, 'rate_limited');
    const wait = Date.parse(first.retryAt!) - Date.now();
    assert.ok(wait > 115_000 && wait <= 120_000, `waits ${wait} ms`);
    const other = await lookupIndicator('8.8.8.8', 'ip');
    assert.equal(by(other, 'abuseipdb').status, 'rate_limited');
    assert.equal(by(other, 'virustotal').status, 'ok');
    assert.deepEqual([callsTo('abuseipdb'), callsTo('virustotal')], [1, 2]);
    assert.ok(getThreatProviderStatus().find((p) => p.provider === 'abuseipdb')!.retryAt);
  },

  'failures are not saved, so the next lookup tries again': async () => {
    const db = setup();
    replies['virustotal.com'] = { status: 500, body: 'oops' };
    assert.equal(by(await lookupIndicator(IP, 'ip'), 'virustotal').status, 'unavailable');
    assert.equal(db.rows('threat_intel_cache').length, 2);
    replies['virustotal.com'] = vt(5);
    assert.equal(by(await lookupIndicator(IP, 'ip'), 'virustotal').verdict, 'malicious');
  },

  'malformed replies are refused, not guessed': async () => {
    for (const body of ['<html>', '[]', 'null', '{}', { data: {} }, { data: { abuseConfidenceScore: '90', totalReports: 1 } }]) {
      setup();
      replies['abuseipdb.com'] = { body };
      const p = by(await lookupIndicator(IP, 'ip'), 'abuseipdb');
      assert.deepEqual([p.status, p.verdict], ['unavailable', undefined], JSON.stringify(body));
    }
    setup();
    replies['virustotal.com'] = { status: 404, body: { error: { code: 'NotFoundError' } } };
    assert.equal(by(await lookupIndicator(IP, 'ip'), 'virustotal').verdict, 'no_data');
  },

  'keys go only to their own source and never into results': async () => {
    const db = setup();
    replies['virustotal.com'] = { status: 401, body: {} };
    replies['abuseipdb.com'] = { fail: 'network' };
    const result = await lookupIndicator(IP, 'ip');
    assert.equal(by(result, 'virustotal').status, 'auth_error');
    for (const { url, init } of calls) {
      assert.ok(url.startsWith('https://') && !url.includes('secret-'), url);
      assert.equal(init.redirect, 'error');
      const sent = JSON.stringify(init.headers).match(/secret-\w+/g)!;
      const own = url.includes('abuseipdb') ? 'secret-abuse' : url.includes('virustotal') ? 'secret-vt' : 'secret-otx';
      assert.deepEqual(sent, [own]);
    }
    const visible = JSON.stringify([result, getThreatProviderStatus(), db.rows('threat_intel_cache')]);
    assert.ok(!visible.includes('secret-'), 'a key leaked');
  },

  'domains use the sources that support them': async () => {
    setup();
    replies['indicators/hostname/'] = otx(4);
    replies['indicators/domain/'] = otx(0);
    const r = await lookupIndicator('www.bad-site.com', 'domain');
    assert.equal(by(r, 'abuseipdb').status, 'not_supported');
    assert.equal(callsTo('abuseipdb'), 0);
    assert.ok(calls.some((c) => c.url === 'https://www.virustotal.com/api/v3/domains/www.bad-site.com'));
    assert.match(by(r, 'otx').summary, /4 community report/);
    assert.match(r.report.reason, /2 of 2 sources answered/);
  },

  'missing table or database outage still gives an answer': async () => {
    const db = setup();
    for (const [code, hint] of [['PGRST205', /002_threat_intel_cache\.sql/], ['', /^$/]] as const) {
      resetThreatIntelForTest();
      db.failure = (table) => (table === 'threat_intel_cache' ? { code, message: 'x' } : null);
      const r = await lookupIndicator(IP, 'ip');
      assert.equal(r.report.verdict, 'not_flagged');
      assert.equal(r.cache.persisted, false);
      assert.match(r.cache.hint ?? '', hint);
      const before = calls.length;
      await lookupIndicator(IP, 'ip');
      assert.equal(calls.length, before, 'memory copy is used');
    }
  },

  'simultaneous lookups of one value spend one request': async () => {
    setup();
    await Promise.all(Array.from({ length: 5 }, () => lookupIndicator(IP, 'ip')));
    assert.deepEqual([callsTo('abuseipdb'), callsTo('virustotal'), callsTo('otx')], [1, 1, 1]);
  },

  'observed list has real public values only and contacts nobody': async () => {
    const db = setup();
    const at = '2026-12-27T06:00:00.000Z';
    db.rows('anomalies').push(
      { id: '1', ip: IP, asset: '192.168.1.10', severity: 'HIGH', observed_at: at, source_type: 'suricata_eve' },
      { id: '2', ip: '8.8.4.4', asset: '192.168.1.10', severity: 'HIGH', observed_at: at, source_type: 'simulated' }
    );
    db.rows('network_flows').push({ id: 'f', source_ip: '192.168.1.10', dest_ip: '1.1.1.1', recorded_at: at, source_type: 'suricata_eve' });
    db.rows('suricata_events').push(
      { id: 'd', event_type: 'dns', origin_type: 'suricata_eve', event_timestamp: at, raw_eve: { dns: { rrname: 'example.com' } } },
      { id: 't', event_type: 'tls', origin_type: 'suricata_eve', event_timestamp: at, raw_eve: { tls: { sni: 'nas.local' } } }
    );
    const { indicators } = await listObservedIndicators();
    assert.deepEqual(indicators.map((i) => i.indicator).sort(), ['1.1.1.1', IP, 'example.com']);
    assert.deepEqual([indicators[0].indicator, indicators[0].alertCount, indicators[0].maxSeverity, indicators[0].report], [IP, 1, 'HIGH', null]);
    assert.equal(calls.length, 0);
    replies['abuseipdb.com'] = abuse(80, 9);
    await lookupIndicator(IP, 'ip');
    assert.equal((await listObservedIndicators()).indicators[0].report?.verdict, 'malicious');
  },

  'lookup endpoint needs the token and refuses private addresses': async () => {
    setup();
    const server = http.createServer(vercelApp);
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const { port } = server.address() as { port: number };
    const post = (indicator: unknown, token = process.env.CYBERORBIT_API_TOKEN) =>
      fetch(`http://127.0.0.1:${port}/api/threat-intel/lookup`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ indicator }),
      });
    try {
      assert.equal((await post(IP, 'wrong')).status, 401);
      const refused = await post('192.168.1.10');
      assert.deepEqual([refused.status, (await refused.json()).code], [400, 'NOT_PUBLIC']);
      assert.equal((await post({ $ne: 1 })).status, 400);
      assert.equal(calls.length, 0);
      const ok = await post(IP);
      assert.deepEqual([ok.status, (await ok.json()).report.verdict], [200, 'not_flagged']);
      assert.equal((await fetch(`http://127.0.0.1:${port}/api/threat-intel/status`)).status, 401);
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
