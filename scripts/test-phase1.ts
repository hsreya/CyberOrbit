import assert from 'node:assert/strict';
import http from 'node:http';
import {
  parseSuricataEveInput,
  suricataEventToCorrelatableAnomaly,
} from '../server/engines/suricataIngestor.ts';
import {
  buildAttackIncidents,
  scoreEventPair,
} from '../server/engines/attackChainEngine.ts';
import vercelApp from '../api/index.ts';
import type { CorrelatableEvent } from '../server/types.ts';

async function testSuricataParser() {
  const eveLines = [
    JSON.stringify({
      timestamp: '2026-12-19T10:00:00.000Z',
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
      http: {
        hostname: 'edge-api-02',
        url: '/.env',
        http_method: 'GET',
      },
    }),
    'not-valid-json-line',
    JSON.stringify({
      timestamp: '2026-12-19T10:02:00.000Z',
      event_type: 'flow',
      flow_id: 1002,
      src_ip: '185.220.101.42',
      src_port: 54322,
      dest_ip: '10.0.1.20',
      dest_port: 443,
      proto: 'TCP',
      flow: {
        bytes_toserver: 1200,
        bytes_toclient: 400,
        pkts_toserver: 12,
        pkts_toclient: 8,
      },
    }),
  ].join('\n');

  const parsed = parseSuricataEveInput({ eveJsonLines: eveLines }, 'suricata_eve');
  assert.equal(parsed.events.length, 2, 'Should parse 2 valid EVE records');
  assert.equal(parsed.parseErrors.length, 1, 'Should report 1 malformed JSON line');
  assert.equal(parsed.events[0].severity, 'HIGH');
  assert.equal(parsed.events[0].asset, 'edge-api-02');

  const anomaly = suricataEventToCorrelatableAnomaly(parsed.events[0]);
  assert.ok(anomaly, 'Alert EVE record should convert to correlatable anomaly');
  assert.equal(anomaly.confidence, null, 'Suricata signature alert should not fabricate ML confidence');
  console.log('PASS: Suricata EVE parser & normalization');
}

async function testAttackChainCorrelation() {
  const baseTime = Date.parse('2026-12-19T10:00:00.000Z');

  // 1. Two causally linked events (Recon -> SQLi on same asset within 3 minutes)
  const scanEvent: CorrelatableEvent = {
    id: 'evt-scan-1',
    severity: 'MEDIUM',
    event: 'ET SCAN Port Scan Probe',
    ip: '185.220.101.42',
    asset: 'edge-api-02',
    timestamp: '10:00:00',
    observedAtIso: new Date(baseTime).toISOString(),
    status: 'UNREVIEWED',
    confidence: 88,
    payloadSnippet: 'SYN scan ports 80,443',
    geoOrigin: 'Frankfurt, DE',
    sourceType: 'suricata_eve',
    destPort: 443,
    proto: 'TCP',
  };

  const sqliEvent: CorrelatableEvent = {
    id: 'evt-sqli-1',
    severity: 'CRITICAL',
    event: 'SQL Injection UNION SELECT Payload',
    ip: '185.220.101.42',
    asset: 'edge-api-02',
    timestamp: '10:03:00',
    observedAtIso: new Date(baseTime + 3 * 60 * 1000).toISOString(),
    status: 'UNREVIEWED',
    confidence: 96,
    payloadSnippet: "GET /api/v2/products?q=1' UNION SELECT * FROM users--",
    geoOrigin: 'Frankfurt, DE',
    sourceType: 'suricata_eve',
    destPort: 443,
    proto: 'TCP',
  };

  // 2. Unrelated event sharing ONLY the same IP hours later on a different asset/port/tactic
  const unrelatedSameIpEvent: CorrelatableEvent = {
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

  const unrelatedScore = scoreEventPair(scanEvent, unrelatedSameIpEvent);
  assert.equal(
    unrelatedScore.weight,
    0,
    'Events sharing ONLY an IP across unrelated time/assets must not be correlated'
  );

  const incidents = buildAttackIncidents([scanEvent, sqliEvent, unrelatedSameIpEvent]);
  assert.equal(incidents.length, 2, 'Should produce 2 incidents: 1 correlated chain + 1 isolated event');

  const mainChain = incidents.find((i) => i.eventCount === 2);
  assert.ok(mainChain, 'Should find the 2-event correlated attack chain');
  assert.equal(mainChain.severity, 'CRITICAL');
  assert.ok(mainChain.correlationScore > 50, 'Correlated chain score should exceed isolated event score');
  assert.equal(mainChain.mlConfidence, 92);
  assert.ok(mainChain.observedStages.includes('Reconnaissance'));
  assert.ok(mainChain.observedStages.includes('Initial Access'));
  assert.ok(mainChain.edges.some((e) => e.relationshipType === 'PROGRESSED_TO'));

  console.log('PASS: Attack Chain causal correlation & IP-only isolation guard');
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

    const copilotRes = await fetch(`${baseUrl}/api/copilot`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: 'Status check' }),
    });
    assert.equal(copilotRes.status, 200);
    const copilotJson = await copilotRes.json();
    assert.ok(typeof copilotJson.reply === 'string' && copilotJson.reply.length > 0);

    const simRes = await fetch(`${baseUrl}/api/simulate-attack`, { method: 'POST' });
    assert.equal(simRes.status, 200);
    const simJson = await simRes.json();
    assert.ok(simJson.anomaly && simJson.vector);

    const corrRes = await fetch(`${baseUrl}/api/attack-chains/correlate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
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
    assert.equal(corrJson.incidents[0].eventCount, 2);

    const eveBadRes = await fetch(`${baseUrl}/api/suricata/eve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(eveBadRes.status, 400);

    console.log('PASS: Vercel shared router endpoints (/api/* and /*)');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function main() {
  await testSuricataParser();
  await testAttackChainCorrelation();
  await testVercelAppRoutes();
}

main().catch((err) => {
  console.error('Phase 1 test failure:', err);
  process.exit(1);
});
