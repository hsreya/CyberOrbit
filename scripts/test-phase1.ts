import './test-env.ts';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {
  correlateAndPersistSuricataAnomalies,
  ingestSuricataEvePayload,
  parseSuricataEveInput,
  pollConfiguredSuricataEveFile,
  resetSuricataWatcherStateForTest,
  suricataEventToCorrelatableAnomaly,
} from '../server/engines/suricataIngestor.ts';
import {
  buildAttackIncidents,
  scoreEventPair,
} from '../server/engines/attackChainEngine.ts';
import vercelApp from '../api/index.ts';
import { setSupabaseClientsForTest } from '../server/db/supabaseAdmin.ts';
import { FakeSupabase } from './fake-supabase.ts';
import type { CorrelatableEvent } from '../server/types.ts';

async function testStatsUnsupportedAndMalformedParsing() {
  resetSuricataWatcherStateForTest();

  const eveLines = [
    // Valid Suricata 8.x stats heartbeat (no src_ip/dest_ip)
    JSON.stringify({
      timestamp: '2026-12-22T07:00:38.972928+0000',
      event_type: 'stats',
      stats: {
        uptime: 8,
        capture: { kernel_packets: 1420, kernel_drops: 0, errors: 0 },
        flow: { total: 42, active: 7 },
        detect: {
          alert: 1,
          engines: [{ id: 0, rules_loaded: 53766 }],
        },
      },
    }),
    // Valid unsupported non-IP event type
    JSON.stringify({
      timestamp: '2026-12-22T07:00:39.000000+0000',
      event_type: 'engine',
      engine: { message: 'Suricata initialized' },
    }),
    // Valid alert event
    JSON.stringify({
      timestamp: '2026-12-22T07:00:40.000000+0000',
      event_type: 'alert',
      flow_id: 1001,
      src_ip: '185.220.101.42',
      src_port: 54321,
      dest_ip: '10.0.1.20',
      dest_port: 443,
      proto: 'TCP',
      app_proto: 'http',
      alert: {
        action: 'allowed',
        signature_id: 2010935,
        signature: 'ET SCAN Potential HTTP Scan',
        category: 'Attempted Information Leak',
        severity: 2,
      },
      http: { hostname: 'edge-api-02', url: '/.env', http_method: 'GET' },
    }),
    // Valid flow event
    JSON.stringify({
      timestamp: '2026-12-22T07:00:41.000000+0000',
      event_type: 'flow',
      flow_id: 1002,
      src_ip: '192.168.1.50',
      src_port: 51111,
      dest_ip: '10.0.1.10',
      dest_port: 443,
      proto: 'TCP',
      flow: { bytes_toserver: 1200, bytes_toclient: 400, pkts_toserver: 12, pkts_toclient: 8 },
    }),
    // Genuine malformed JSON line
    '{broken-json-line',
    // Genuine invalid IP-required alert missing src_ip/dest_ip
    JSON.stringify({
      timestamp: '2026-12-22T07:00:42.000000+0000',
      event_type: 'alert',
      alert: { signature: 'Incomplete alert' },
    }),
  ].join('\n');

  const parsed = parseSuricataEveInput({ eveJsonLines: eveLines }, 'suricata_eve');
  assert.equal(parsed.statsCount, 1, 'Should count valid stats event separately');
  assert.equal(parsed.latestStats?.rulesLoaded, 53766);
  assert.equal(parsed.latestStats?.kernelPackets, 1420);
  assert.equal(parsed.latestStats?.activeFlows, 7);
  assert.equal(parsed.ignoredCount, 1, 'Should ignore valid non-IP event type without error');
  assert.deepEqual(parsed.ignoredEventTypes, ['engine']);
  assert.equal(parsed.events.length, 2, 'Should normalize 1 alert + 1 flow');
  assert.equal(parsed.parseErrors.length, 2, 'Only malformed JSON + invalid alert should fail');

  const ingest = await ingestSuricataEvePayload({ eveJsonLines: eveLines }, 'suricata_eve');
  assert.equal(ingest.statsCount, 1);
  assert.equal(ingest.ignoredCount, 1);
  assert.equal(ingest.alertsGenerated, 1);
  assert.equal(ingest.flowsGenerated, 1);
  assert.equal(ingest.failedLines, 2);

  const anomaly = suricataEventToCorrelatableAnomaly(parsed.events[0]);
  assert.ok(anomaly);
  assert.equal(anomaly.confidence, null);
  console.log('PASS: Stats, unsupported types, valid flow/alert, and malformed JSON handling');
}

async function testSafeTailingPartialLinesRestartAndRotation() {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cyberorbit-eve-test-'));
  const eveFile = path.join(tmpDir, 'eve.json');

  try {
    const historicalFlow = JSON.stringify({
      timestamp: '2026-12-22T06:00:00.000Z',
      event_type: 'flow',
      flow_id: 1,
      src_ip: '10.0.0.5',
      dest_ip: '10.0.1.10',
      dest_port: 443,
      proto: 'TCP',
      flow: { bytes_toserver: 100, bytes_toclient: 200, pkts_toserver: 2, pkts_toclient: 2 },
    });
    const historicalStats = JSON.stringify({
      timestamp: '2026-12-22T06:01:00.000Z',
      event_type: 'stats',
      stats: { uptime: 10, capture: { kernel_packets: 50, kernel_drops: 0, errors: 0 } },
    });

    await fs.writeFile(eveFile, `${historicalFlow}\n${historicalStats}\n`, 'utf8');
    const initialSize = (await fs.stat(eveFile)).size;

    // 1. Default restart mode ('end'): does NOT replay historical file
    resetSuricataWatcherStateForTest();
    const firstPoll = await pollConfiguredSuricataEveFile({
      evePath: eveFile,
      initialPosition: 'end',
      backfillBytes: 0,
      resumeFromDb: false,
    });
    assert.equal(firstPoll.status.bytesOffset, initialSize, 'Default end mode must seek to EOF');
    assert.equal(firstPoll.ingestResult, null, 'Default end mode must not replay historical lines');
    assert.equal(firstPoll.status.processingFailures, 0);

    // 2. Partial JSON line written without trailing newline: must NOT error or advance past partial line
    const alertLine = JSON.stringify({
      timestamp: new Date().toISOString(),
      event_type: 'alert',
      flow_id: 2001,
      src_ip: '45.155.205.91',
      dest_ip: '10.0.1.20',
      dest_port: 443,
      proto: 'TCP',
      alert: {
        signature_id: 2010935,
        signature: 'ET SCAN Recon Probe',
        category: 'Attempted Information Leak',
        severity: 2,
      },
    });
    const half = Math.floor(alertLine.length / 2);
    await fs.appendFile(eveFile, alertLine.slice(0, half), 'utf8');

    const partialPoll = await pollConfiguredSuricataEveFile({
      evePath: eveFile,
      initialPosition: 'end',
      resumeFromDb: false,
    });
    assert.equal(partialPoll.status.bytesOffset, initialSize, 'Must not advance offset on partial line');
    assert.equal(partialPoll.status.processingFailures, 0, 'Partial line must not count as parse failure');
    assert.equal(partialPoll.ingestResult, null);

    // Finish writing the rest of the line + newline
    await fs.appendFile(eveFile, `${alertLine.slice(half)}\n`, 'utf8');

    const completedPoll = await pollConfiguredSuricataEveFile({
      evePath: eveFile,
      initialPosition: 'end',
      resumeFromDb: false,
    });
    assert.ok(completedPoll.ingestResult, 'Should ingest completed line');
    assert.equal(completedPoll.ingestResult.alertsGenerated, 1);
    assert.equal(completedPoll.status.processingFailures, 0);
    assert.equal(completedPoll.correlatedIncidents.length, 1, 'Background poll must correlate alert');

    // 3. Explicit backfillBytes mode aligns cleanly to newline boundary
    resetSuricataWatcherStateForTest();
    const tailLen = Buffer.byteLength(`${alertLine}\n`, 'utf8');
    const backfillPoll = await pollConfiguredSuricataEveFile({
      evePath: eveFile,
      initialPosition: 'end',
      backfillBytes: tailLen + 10, // lands mid-way inside historicalStats line, must align forward
      resumeFromDb: false,
    });
    assert.ok(backfillPoll.ingestResult);
    assert.equal(backfillPoll.ingestResult.alertsGenerated, 1);
    assert.equal(backfillPoll.status.processingFailures, 0);

    // 4. Explicit 'beginning' mode reads full history
    resetSuricataWatcherStateForTest();
    const beginningPoll = await pollConfiguredSuricataEveFile({
      evePath: eveFile,
      initialPosition: 'beginning',
      resumeFromDb: false,
    });
    assert.ok(beginningPoll.ingestResult);
    assert.equal(beginningPoll.ingestResult.flowsGenerated, 1);
    assert.equal(beginningPoll.ingestResult.statsCount, 1);
    assert.equal(beginningPoll.ingestResult.alertsGenerated, 1);
    assert.equal(beginningPoll.status.processingFailures, 0);

    // 5. Truncation / log rotation resets offset to 0 cleanly
    const rotatedFlow = JSON.stringify({
      timestamp: new Date().toISOString(),
      event_type: 'flow',
      flow_id: 3001,
      src_ip: '10.0.0.9',
      dest_ip: '10.0.1.10',
      dest_port: 80,
      proto: 'TCP',
      flow: { bytes_toserver: 50, bytes_toclient: 50, pkts_toserver: 1, pkts_toclient: 1 },
    });
    await fs.writeFile(eveFile, `${rotatedFlow}\n`, 'utf8');
    const rotatedPoll = await pollConfiguredSuricataEveFile({
      evePath: eveFile,
      initialPosition: 'end',
      resumeFromDb: false,
    });
    assert.ok(rotatedPoll.ingestResult);
    assert.equal(rotatedPoll.ingestResult.flowsGenerated, 1);
    assert.equal(rotatedPoll.correlatedIncidents.length, 0, 'Flow-only batch must skip correlation');

    console.log('PASS: Safe tailing, initial offset, backfill, partial lines, truncation, and correlation trigger');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
    resetSuricataWatcherStateForTest();
  }
}

async function testDeduplicationAndCorrelation() {
  const now = Date.now();
  const scanEve = JSON.stringify({
    timestamp: new Date(now - 60000).toISOString(),
    event_type: 'alert',
    flow_id: 5001,
    src_ip: '185.220.101.42',
    dest_ip: '10.0.1.20',
    dest_port: 443,
    proto: 'TCP',
    alert: { signature_id: 2010935, signature: 'ET SCAN Port Scan', severity: 2 },
  });
  const sqliEve = JSON.stringify({
    timestamp: new Date(now).toISOString(),
    event_type: 'alert',
    flow_id: 5002,
    src_ip: '185.220.101.42',
    dest_ip: '10.0.1.20',
    dest_port: 443,
    proto: 'TCP',
    alert: { signature_id: 2029811, signature: 'ET WEB_SERVER SQL Injection UNION SELECT', severity: 1 },
  });

  // Duplicate lines in input must produce deterministic dedupeKeys
  const parsedA = parseSuricataEveInput({ eveJsonLines: `${scanEve}\n${sqliEve}` });
  const parsedB = parseSuricataEveInput({ eveJsonLines: `${scanEve}\n${sqliEve}` });
  assert.equal(parsedA.events[0].dedupeKey, parsedB.events[0].dedupeKey);

  const anomalies = parsedA.events
    .map(suricataEventToCorrelatableAnomaly)
    .filter((a): a is CorrelatableEvent => a !== null);

  const corr = await correlateAndPersistSuricataAnomalies(anomalies);
  assert.equal(corr.incidents.length, 1, 'Multi-stage scan + SQLi should form 1 correlated incident');
  assert.equal(corr.incidents[0].eventCount, 2);
  assert.ok(corr.incidents[0].edges.some((e) => e.relationshipType === 'PROGRESSED_TO'));

  // Verify IP-only distant events are NOT grouped
  const baseTime = Date.parse('2026-12-19T10:00:00.000Z');
  const unrelated: CorrelatableEvent = {
    id: 'evt-unrelated-1',
    severity: 'LOW',
    event: 'Partner API Token Rate Breach',
    ip: '185.220.101.42',
    asset: 'dns-resolver-04',
    timestamp: '16:45:00',
    observedAtIso: new Date(baseTime + 6.75 * 3600 * 1000).toISOString(),
    status: 'UNREVIEWED',
    confidence: 70,
    payloadSnippet: 'UDP DNS query burst',
    geoOrigin: 'Frankfurt, DE',
    sourceType: 'suricata_eve',
    destPort: 53,
    proto: 'UDP',
  };
  assert.equal(scoreEventPair(anomalies[0], unrelated).weight, 0);
  const split = buildAttackIncidents([...anomalies, unrelated]);
  assert.equal(split.length, 2);

  console.log('PASS: Deduplication keys, background correlation helper, and IP-only isolation guard');
}

async function testVercelAppRoutes() {
  const server = http.createServer(vercelApp);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.status, 'ok');
    assert.equal(healthJson.service, 'CyberOrbit SOC Command');

    const rootHealthRes = await fetch(`${baseUrl}/health`);
    assert.equal(rootHealthRes.status, 200);

    const statusRes = await fetch(`${baseUrl}/api/suricata/status`, {
      headers: { Authorization: `Bearer ${process.env.CYBERORBIT_API_TOKEN}` },
    });
    assert.equal(statusRes.status, 200);
    const statusJson = await statusRes.json();
    assert.ok('statsEventsCount' in statusJson);
    assert.ok('initialPositionMode' in statusJson);

    const copilotRes = await fetch(`${baseUrl}/api/copilot`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${process.env.CYBERORBIT_API_TOKEN}` },
      body: JSON.stringify({ message: 'Status check' }),
    });
    assert.equal(copilotRes.status, 200);

    const simRes = await fetch(`${baseUrl}/api/simulate-attack`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${process.env.CYBERORBIT_API_TOKEN}` },
    });
    assert.equal(simRes.status, 200);

    const corrRes = await fetch(`${baseUrl}/api/attack-chains/correlate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${process.env.CYBERORBIT_API_TOKEN}` },
      body: JSON.stringify({
        persist: false,
        events: [
          {
            id: 'e1',
            severity: 'HIGH',
            event: 'SYN Port Scan',
            ip: '45.155.205.91',
            asset: 'gateway-01',
            observedAtIso: new Date().toISOString(),
          },
          {
            id: 'e2',
            severity: 'CRITICAL',
            event: 'SQL Injection Attempt',
            ip: '45.155.205.91',
            asset: 'gateway-01',
            observedAtIso: new Date(Date.now() + 60000).toISOString(),
          },
        ],
      }),
    });
    assert.equal(corrRes.status, 200);
    const corrJson = await corrRes.json();
    assert.equal(corrJson.incidents.length, 1);

    console.log('PASS: Vercel shared router endpoints (/api/* and /*)');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function main() {
  for (const test of [
    testStatsUnsupportedAndMalformedParsing,
    testSafeTailingPartialLinesRestartAndRotation,
    testDeduplicationAndCorrelation,
    testVercelAppRoutes,
  ]) {
    setSupabaseClientsForTest(new FakeSupabase().client);
    await test();
  }
}

main().catch((err) => {
  console.error('Phase 1 test failure:', err);
  process.exit(1);
});
