import express from 'express';
import { GoogleGenAI } from '@google/genai';
import {
  checkBackendSupabaseHealth,
  formatSupabaseError,
  getSupabaseClients,
  loadServerEnv,
  missingWriteClientStatus,
} from './db/supabaseAdmin.ts';
import {
  correlateAndPersistSuricataAnomalies,
  getSuricataWatcherStatus,
  ingestSuricataEvePayload,
  pollConfiguredSuricataEveFile,
  suricataEventToCorrelatableAnomaly,
} from './engines/suricataIngestor.ts';
import {
  buildAttackIncidents,
  fetchPersistedAttackChains,
} from './engines/attackChainEngine.ts';
import {
  anomalyRowToEvent,
  correlateIntoIncidents,
} from './engines/incidentStore.ts';
import { getNetworkMap } from './engines/networkMap.ts';
import { getSensorHistory } from './engines/sensorUptime.ts';
import { getFeedbackOverview, rankByFeedback, saveFeedback } from './engines/alertFeedback.ts';
import {
  addNote,
  changeStatus,
  decideTechnique,
  getInvestigation,
  InvestigationError,
  markEvidence,
} from './engines/investigation.ts';
import { getHoneypotStatus, startHoneypot, stopHoneypot } from './engines/honeypot.ts';
import { parseIndicator } from './engines/indicator.ts';
import { decideResponse, getResponsePlan, unblockAll } from './engines/response.ts';
import { getSelfTestStatus, startSelfTest } from './engines/selfTest.ts';
import { getLiveTelemetry } from './engines/telemetry.ts';
import {
  getThreatProviderStatus,
  listObservedIndicators,
  lookupIndicator,
} from './engines/threatIntel.ts';
import { limitRequests, RateLimiter } from './rateLimit.ts';
import { requireToken } from './security.ts';
import { LIVE_SOURCES, type CorrelatableEvent } from './types.ts';

function getGeminiClient(): GoogleGenAI | null {
  loadServerEnv();
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) return null;
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

type DatabaseStatus = 'connected' | 'table_missing' | 'unconfigured' | 'error';
let lastDatabaseCheck: { at: number; status: DatabaseStatus } | null = null;

/** Checked at most every 10 seconds, because the health check is open to everyone. */
async function databaseStatus(): Promise<DatabaseStatus> {
  if (lastDatabaseCheck && Date.now() - lastDatabaseCheck.at < 10_000) return lastDatabaseCheck.status;
  const { readClient } = getSupabaseClients();
  let status: DatabaseStatus = 'unconfigured';
  if (readClient) {
    const { error } = await readClient.from('anomalies').select('id').limit(1);
    status = !error ? 'connected' : ['PGRST205', '42P01'].includes(error.code) ? 'table_missing' : 'error';
  }
  lastDatabaseCheck = { at: Date.now(), status };
  return status;
}

export function createApiRouter() {
  loadServerEnv();
  const router = express.Router();
  router.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store'); // answers can hold security data
    next();
  });
  // The dashboard itself needs about 60 requests a minute.
  router.use(limitRequests(new RateLimiter(300, 60_000)));

  // The only open route. It says nothing about the sensor, so nobody can learn when it is blind.
  router.get('/health', async (_req, res) => {
    res.json({
      status: 'ok',
      service: 'CyberOrbit SOC Command',
      timestamp: new Date().toISOString(),
      database: await databaseStatus(),
    });
  });

  // Everything below needs the access token. Bodies are only read afterwards.
  router.use(requireToken);
  router.use(
    ['/copilot', '/simulate-attack', '/analyze-packet', '/threat-intel/lookup', '/self-test/run'],
    limitRequests(new RateLimiter(20, 60_000), 'Too many costly requests.')
  );
  router.use(express.json({ limit: '5mb' }));

  // Detailed System & Persistence Status
  router.get('/system/status', async (_req, res) => {
    const [dbHealth, suricata] = await Promise.all([
      checkBackendSupabaseHealth(),
      getSuricataWatcherStatus(),
    ]);
    res.json({
      timestamp: new Date().toISOString(),
      geminiConfigured: Boolean(process.env.GEMINI_API_KEY),
      supabase: dbHealth,
      suricata,
    });
  });

  // Existing Orbit AI Copilot Chat Endpoint (preserved)
  router.post('/copilot', async (req, res) => {
    try {
      const { message, context, history } = req.body;
      const ai = getGeminiClient();

      if (!ai) {
        return res.json({
          reply:
            'Orbit AI is not configured, so no analysis was performed. Add GEMINI_API_KEY to .env.local and restart the server.',
        });
      }

      const systemInstruction = `You are Orbit AI, an expert Senior SOC (Security Operations Center) Security Copilot embedded in CyberOrbit Command Center.
Your duty is to provide clear, actionable, precise security intelligence, threat analysis, incident response steps, and firewall rule recommendations.
Be professional, concise, authoritative yet helpful. Use technical security terminology (CVEs, TCP flags, WAF, BGP Flowspec, Rate Limiting, GeoIP isolation) naturally.
Context about current dashboard state: ${JSON.stringify(context || {})}`;

      const contents = [
        ...(history || []).map((h: { sender: string; text: string }) => ({
          role: h.sender === 'user' ? 'user' : 'model',
          parts: [{ text: h.text }],
        })),
        {
          role: 'user',
          parts: [{ text: message }],
        },
      ];

      const response = await ai.models.generateContent({
        model: 'gemini-3.6-flash',
        contents,
        config: {
          systemInstruction,
          temperature: 0.7,
        },
      });

      const reply = response.text || 'No response generated from Orbit AI.';
      res.json({ reply });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to query Orbit AI Copilot.';
      console.error('Error in /api/copilot:', err);
      res.status(500).json({
        error: msg,
        reply:
          'Orbit AI could not be reached, so no analysis was performed. Check the server log and try again.',
      });
    }
  });

  // Existing Synthetic Attack Generator Endpoint (preserved)
  router.post('/simulate-attack', async (_req, res) => {
    try {
      const ai = getGeminiClient();
      if (!ai) {
        return res.json({
          scenarioName: 'DDoS SYN Flood Spike',
          vector: { origin: 'FRA / DE', target: 'BOM / IN', riskScore: 84 },
          anomaly: {
            severity: 'CRITICAL',
            event: 'Layer 7 HTTP/2 Flood & SYN Spike',
            ip: `${Math.floor(Math.random() * 200 + 10)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 254 + 1)}`,
            asset: 'auth-gateway-01',
            payloadSnippet: 'POST /v1/auth/login HTTP/2.0 Header: X-Forwarded-For random-spoof',
            confidence: 94,
            mitigationRule: 'Rate-limit 100 req/min per ASN + IP Challenge',
          },
        });
      }

      const prompt = `Generate a realistic synthetic cybersecurity attack scenario for a SOC Command dashboard simulation.
Return a JSON object with:
1. scenarioName (string, e.g. "Credential Stuffing Campaign on Auth Cluster")
2. vector: { origin: "CITY / CC", target: "CITY / CC", riskScore: number (50-98) }
3. anomaly: {
     severity: "CRITICAL" | "HIGH" | "MEDIUM",
     event: string,
     ip: string (IPv4),
     asset: string,
     payloadSnippet: string,
     confidence: number (80-99),
     mitigationRule: string
   }`;

      const response = await ai.models.generateContent({
        model: 'gemini-3.6-flash',
        contents: prompt,
        config: {
          responseMimeType: 'application/json',
          temperature: 0.9,
        },
      });

      const text = response.text || '{}';
      const data = JSON.parse(text);
      res.json(data);
    } catch (err) {
      console.error('Error in /api/simulate-attack:', err);
      res.json({
        scenarioName: 'UDP Amplification Attack',
        vector: { origin: 'SGP / SG', target: 'IHN / US', riskScore: 78 },
        anomaly: {
          severity: 'HIGH',
          event: 'NTP Reflection Volumetric Spike',
          ip: '198.51.100.42',
          asset: 'dns-resolver-04',
          payloadSnippet: 'UDP / 123 MONLIST packet surge',
          confidence: 88,
          mitigationRule: 'Drop NTP monlist requests at edge router',
        },
      });
    }
  });

  // Existing Deep Anomaly Payload Analyzer Endpoint (preserved)
  router.post('/analyze-packet', async (req, res) => {
    try {
      const { anomaly } = req.body;
      const ai = getGeminiClient();

      if (!ai) {
        return res.json({
          analysis:
            'Orbit AI is not configured, so this event was not analyzed. Add GEMINI_API_KEY to .env.local and restart the server.',
        });
      }

      const prompt = `Perform a SOC Incident Triage Analysis for this detected threat anomaly:
${JSON.stringify(anomaly, null, 2)}

Provide a structured analysis including:
1. Threat summary & intent
2. Risk assessment & potential business impact
3. 3-4 clear step-by-step containment & mitigation instructions.`;

      const response = await ai.models.generateContent({
        model: 'gemini-3.6-flash',
        contents: prompt,
      });

      res.json({
        analysis: response.text,
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Analysis failed';
      res.status(500).json({ error: msg });
    }
  });

  // --- Phase 1: Suricata EVE JSON Ingestion Pipeline ---

  router.get('/suricata/status', async (_req, res) => {
    const status = await getSuricataWatcherStatus();
    res.json(status);
  });

  router.get('/suricata/events', async (req, res) => {
    const { readClient } = getSupabaseClients();
    if (!readClient) {
      return res.status(503).json({
        events: [],
        persistence: missingWriteClientStatus('Supabase read client not configured.'),
      });
    }
    const limit = Math.min(200, Math.max(1, Number(req.query.limit || 50)));
    const { data, error } = await readClient
      .from('suricata_events')
      .select('*')
      .order('event_timestamp', { ascending: false })
      .limit(limit);

    if (error) {
      return res.status(503).json({
        events: [],
        persistence: formatSupabaseError(error, 'Failed to load suricata_events'),
      });
    }

    res.json({
      events: data || [],
      persistence: { persisted: true, target: 'supabase', recordsWritten: (data || []).length },
    });
  });

  router.post('/suricata/poll', async (_req, res) => {
    const result = await pollConfiguredSuricataEveFile();
    res.json(result);
  });

  router.post('/suricata/eve', async (req, res) => {
    const { eveJsonLines, events, originType, correlate = true } = req.body || {};
    if (!eveJsonLines && !Array.isArray(events)) {
      return res.status(400).json({
        error: 'Request body must include eveJsonLines (string) or events (array).',
      });
    }

    const origin = originType === 'simulated' ? 'simulated' : 'suricata_eve';
    const ingestResult = await ingestSuricataEvePayload(
      { eveJsonLines, events },
      origin
    );

    let incidents: ReturnType<typeof buildAttackIncidents> = [];
    let incidentPersistence = null;
    let skippedUnchangedIncidents = 0;

    if (correlate && ingestResult.anomalies.length > 0) {
      const corrResult = await correlateAndPersistSuricataAnomalies(ingestResult.anomalies);
      incidents = corrResult.incidents;
      incidentPersistence = corrResult.persistence;
      skippedUnchangedIncidents = corrResult.skippedUnchanged;
    }

    const dbAllPersisted =
      ingestResult.persistence.suricataEvents.persisted &&
      ingestResult.persistence.anomalies.persisted &&
      ingestResult.persistence.networkFlows.persisted &&
      (incidentPersistence ? incidentPersistence.persisted : true);

    res.status(dbAllPersisted ? 200 : 207).json({
      ...ingestResult,
      incidents,
      incidentPersistence,
      skippedUnchangedIncidents,
      dbAllPersisted,
    });
  });

  // --- Live dashboard telemetry (stored Suricata records only) ---

  router.get('/telemetry/live', async (_req, res) => {
    const [result, sensor] = await Promise.all([getLiveTelemetry(), getSuricataWatcherStatus()]);
    res.status(result.telemetry ? 200 : 503).json({ ...result, sensor });
  });

  router.get('/sensor/history', async (req, res) => {
    res.json(await getSensorHistory(req.query.since));
  });

  router.get('/network-map', async (req, res) => {
    try {
      res.json(await getNetworkMap(req.query.hours));
    } catch (err) {
      console.error('Error in /api/network-map:', err);
      res.status(503).json({ error: 'The stored connections could not be read from the database.' });
    }
  });

  router.get('/flows', async (req, res) => {
    const { readClient } = getSupabaseClients();
    if (!readClient) {
      return res.status(503).json({ flows: [], persistence: missingWriteClientStatus() });
    }
    const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 50));
    const { data, error } = await readClient
      .from('network_flows')
      .select('id,source_ip,source_port,dest_ip,dest_port,protocol,bytes,packets,status,recorded_at')
      .eq('source_type', 'suricata_eve')
      .order('recorded_at', { ascending: false })
      .limit(limit);
    if (error) {
      return res.status(503).json({
        flows: [],
        persistence: formatSupabaseError(error, 'Failed to read network flows'),
      });
    }
    res.json({ flows: data || [], persistence: { persisted: true, target: 'supabase' } });
  });

  // --- Phase 3: Threat Intelligence ---

  router.get('/threat-intel/status', (_req, res) => {
    res.json({ providers: getThreatProviderStatus() });
  });

  router.get('/threat-intel/indicators', async (_req, res) => {
    try {
      res.json(await listObservedIndicators());
    } catch (err) {
      const error = err instanceof Error ? err.message : 'Stored records could not be read.';
      res.status(503).json({ indicators: [], error });
    }
  });

  // POST, because it spends the provider quota.
  router.post('/threat-intel/lookup', async (req, res) => {
    const parsed = parseIndicator(req.body?.indicator);
    if (parsed.ok === false) return res.status(400).json({ code: parsed.code, error: parsed.error });
    try {
      res.json(await lookupIndicator(parsed.indicator, parsed.type));
    } catch (err) {
      console.error('Error in /api/threat-intel/lookup:', err);
      res.status(500).json({ error: 'The lookup failed. Check the server log.' });
    }
  });

  // --- Phase 1: Persistent Anomalies Endpoints ---

  router.get('/anomalies', async (req, res) => {
    const { readClient } = getSupabaseClients();
    if (!readClient) {
      return res.status(503).json({
        anomalies: [],
        persistence: missingWriteClientStatus('Supabase client not configured.'),
      });
    }
    const limit = Math.min(200, Math.max(1, Number(req.query.limit || 100)));
    const source = req.query.source;
    const newest = (onlyUnreviewed: boolean) => {
      let query = readClient.from('anomalies').select('*');
      if (source === 'live') {
        query = query.in('source_type', LIVE_SOURCES);
      } else if (source === 'suricata_eve' || source === 'simulated' || source === 'manual') {
        query = query.eq('source_type', source);
      }
      if (onlyUnreviewed) query = query.eq('status', 'UNREVIEWED');
      return query.order('observed_at', { ascending: false }).limit(limit);
    };
    // The live list also gets its newest unreviewed alerts, so many reviewed ones cannot push those out.
    const [all, open] = await Promise.all([newest(false), source === 'live' ? newest(true) : null]);
    const error = all.error || open?.error;
    const data = [...new Map([...(all.data || []), ...(open?.data || [])].map((row) => [row.id, row])).values()]
      .sort((a, b) => Date.parse(b.observed_at) - Date.parse(a.observed_at));

    if (error) {
      return res.status(503).json({
        anomalies: [],
        persistence: formatSupabaseError(error, 'Failed to read anomalies from Supabase'),
      });
    }

    const anomalies = await rankByFeedback(data.map((row) => ({
      id: row.id,
      severity: row.severity,
      event: row.event,
      ip: row.ip,
      asset: row.asset,
      timestamp: row.timestamp,
      observedAtIso: row.observed_at,
      status: row.status,
      confidence: Number(row.confidence || 0),
      payloadSnippet: row.payload_snippet || '',
      geoOrigin: row.geo_origin || 'Unknown',
      cveId: row.cve_id || undefined,
      attackVector: row.attack_vector || undefined,
      sourceType: row.source_type || 'suricata_eve',
      srcPort: row.src_port || undefined,
      destPort: row.dest_port || undefined,
      proto: row.proto || undefined,
    })));

    res.json({
      anomalies,
      persistence: { persisted: true, target: 'supabase', recordsWritten: anomalies.length },
    });
  });

  router.post('/anomalies/:id/status', async (req, res) => {
    const { id } = req.params;
    const { status } = req.body || {};
    const valid = ['UNREVIEWED', 'CONFIRMED', 'MITIGATED', 'DISMISSED'];
    if (!valid.includes(status)) {
      return res.status(400).json({ error: `Invalid status. Expected one of ${valid.join(', ')}` });
    }

    const { writeClient } = getSupabaseClients();
    if (!writeClient) {
      return res.status(503).json({ persistence: missingWriteClientStatus() });
    }

    const { data, error } = await writeClient
      .from('anomalies')
      .update({ status })
      .eq('id', id)
      .select('id');

    if (error) {
      return res.status(503).json({
        persistence: formatSupabaseError(error, `Failed to update anomaly ${id}`),
      });
    }

    if (!data || data.length === 0) {
      return res.status(404).json({ error: `Alert ${id} was not found.` });
    }

    res.json({
      id,
      status,
      persistence: { persisted: true, target: 'supabase', recordsWritten: 1 },
    });
  });

  // --- Phase 1: Attack Chain Intelligence Endpoints ---

  router.get('/attack-chains', async (_req, res) => {
    const result = await fetchPersistedAttackChains();
    if (!result.persistence.persisted) {
      return res.status(503).json(result);
    }
    res.json(result);
  });

  // --- Phase 5: Investigation ---

  /** Runs an investigation action and turns expected problems into a clear answer. */
  const investigate =
    (action: (id: string, body: Record<string, unknown>) => Promise<unknown>) =>
    async (req: express.Request, res: express.Response) => {
      try {
        res.json((await action(req.params.id, req.body || {})) ?? { saved: true });
      } catch (err) {
        if (err instanceof InvestigationError) {
          return res.status(err.http).json({ error: err.message, ...err.extra });
        }
        console.error('[investigation]', err);
        res.status(500).json({ error: 'The request failed. See the server log.' });
      }
    };

  router.get('/incidents/:id/investigation', investigate((id) => getInvestigation(id)));
  router.post('/incidents/:id/notes', investigate(addNote));
  router.post('/incidents/:id/evidence', investigate(markEvidence));
  router.post('/incidents/:id/techniques', investigate(decideTechnique));
  router.post(
    '/incidents/:id/status',
    investigate(async (id, body) => ({ id, ...(await changeStatus(id, body)) }))
  );

  // --- Phase 8: Analyst feedback. It changes the order of alerts, never what is stored about them. ---
  router.get('/alert-feedback', investigate(() => getFeedbackOverview()));
  router.post('/anomalies/:id/feedback', investigate(saveFeedback));

  // --- Phase 7: Guided response. Real blocks need an analyst's approval and the helper in Ubuntu. ---
  router.get('/incidents/:id/response', investigate((id) => getResponsePlan(id)));
  router.post('/incidents/:id/response', investigate(decideResponse));
  router.post('/firewall/unblock-all', investigate((_id, body) => unblockAll(body)));

  router.get('/self-test', async (_req, res) => {
    res.json(await getSelfTestStatus());
  });
  router.post('/self-test/run', async (_req, res) => {
    const { started, reason } = startSelfTest();
    res.status(started ? 202 : 409).json(started ? await getSelfTestStatus() : { error: reason });
  });

  // --- Phase 8: Honeypot. Off until an analyst starts it. ---
  router.get('/honeypot', (_req, res) => {
    res.json(getHoneypotStatus());
  });
  router.post('/honeypot/start', async (_req, res) => {
    const { started, reason } = await startHoneypot();
    res.status(started ? 200 : 409).json(started ? getHoneypotStatus() : { error: reason });
  });
  router.post('/honeypot/stop', async (_req, res) => {
    const { stopped, reason } = await stopHoneypot();
    res.status(stopped ? 200 : 409).json(stopped ? getHoneypotStatus() : { error: reason });
  });

  router.post('/attack-chains/correlate', async (req, res) => {
    const { events, persist = true } = req.body || {};
    let sourceEvents: CorrelatableEvent[] = [];

    if (Array.isArray(events) && events.length > 0) {
      sourceEvents = events.map((ev: Partial<CorrelatableEvent>, idx: number) => ({
        id: ev.id || `evt-input-${idx}-${Date.now()}`,
        severity: ev.severity || 'MEDIUM',
        event: ev.event || 'Security Event',
        ip: ev.ip || '0.0.0.0',
        destIp: ev.destIp,
        asset: ev.asset || 'unknown-asset',
        timestamp: ev.timestamp || new Date().toISOString().slice(11, 19),
        observedAtIso: ev.observedAtIso || new Date().toISOString(),
        status: ev.status || 'UNREVIEWED',
        confidence: typeof ev.confidence === 'number' ? ev.confidence : null,
        payloadSnippet: ev.payloadSnippet || '',
        geoOrigin: ev.geoOrigin || 'Unknown',
        cveId: ev.cveId,
        attackVector: ev.attackVector,
        sourceType: ev.sourceType || 'manual',
        srcPort: ev.srcPort,
        destPort: ev.destPort,
        proto: ev.proto,
        category: ev.category,
        flowId: ev.flowId,
      }));
    } else {
      // Load real persisted anomalies & suricata events from Supabase
      const { readClient } = getSupabaseClients();
      if (!readClient) {
        return res.status(503).json({
          incidents: [],
          persistence: missingWriteClientStatus('Supabase client not configured to load events.'),
        });
      }

      const [anomRes, eveRes] = await Promise.all([
        readClient
          .from('anomalies')
          .select('*')
          .order('observed_at', { ascending: false })
          .limit(100),
        readClient
          .from('suricata_events')
          .select('*')
          .order('event_timestamp', { ascending: false })
          .limit(100),
      ]);

      if (anomRes.error && eveRes.error) {
        return res.status(503).json({
          incidents: [],
          persistence: formatSupabaseError(
            anomRes.error,
            'Failed to load anomalies or suricata_events from Supabase'
          ),
        });
      }

      const fromAnomalies: CorrelatableEvent[] = (anomRes.data || []).map(anomalyRowToEvent);

      const seenIds = new Set(fromAnomalies.map((e) => e.id));
      const fromSuricata: CorrelatableEvent[] = [];
      for (const row of eveRes.data || []) {
        if (seenIds.has(row.id)) continue;
        const converted = suricataEventToCorrelatableAnomaly({
          id: row.id,
          dedupeKey: row.dedupe_key,
          eventTimestamp: row.event_timestamp,
          eventType: row.event_type,
          flowId: row.flow_id || undefined,
          srcIp: row.src_ip,
          srcPort: row.src_port || undefined,
          destIp: row.dest_ip,
          destPort: row.dest_port || undefined,
          proto: row.proto,
          appProto: row.app_proto || undefined,
          severity: row.severity,
          signature: row.signature || undefined,
          signatureId: row.signature_id || undefined,
          category: row.category || undefined,
          action: row.action || undefined,
          asset: row.asset,
          originType: row.origin_type || 'suricata_eve',
          rawEve: row.raw_eve || {},
        });
        if (converted) {
          fromSuricata.push(converted);
        }
      }

      sourceEvents = [...fromAnomalies, ...fromSuricata];
    }

    const { incidents, persistence } = persist
      ? await correlateIntoIncidents(sourceEvents)
      : {
          incidents: buildAttackIncidents(sourceEvents),
          persistence: { persisted: false, target: 'supabase' as const, recordsWritten: 0 },
        };

    res.status(!persist || persistence.persisted ? 200 : 207).json({
      incidents,
      inputEventCount: sourceEvents.length,
      persistence,
    });
  });

  // Broken or oversized bodies and unexpected errors: a short answer, never internal details.
  router.use((err: { status?: number }, _req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (res.headersSent) return next(err);
    const status = err.status && err.status >= 400 && err.status < 500 ? err.status : 500;
    if (status === 500) console.error('[api]', err);
    const error = status === 413 ? 'The request is too large.' : status < 500 ? 'The request could not be read.' : 'The request failed. See the server log.';
    res.status(status).json({ error });
  });

  return router;
}
