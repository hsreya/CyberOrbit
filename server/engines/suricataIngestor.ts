import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  formatSupabaseError,
  getSupabaseClients,
  loadServerEnv,
  missingWriteClientStatus,
} from '../db/supabaseAdmin.ts';
import {
  buildAttackIncidents,
  persistAttackIncidents,
} from './attackChainEngine.ts';
import type {
  AttackIncident,
  CorrelatableEvent,
  NormalizedSuricataEvent,
  PersistenceStatus,
  SeverityLevel,
} from '../types.ts';

export type SuricataInitialPosition = 'end' | 'beginning';

export interface SuricataStatsSnapshot {
  timestamp: string;
  uptimeSec: number | null;
  kernelPackets: number | null;
  kernelDrops: number | null;
  captureErrors: number | null;
  alertsTotal: number | null;
  rulesLoaded: number | null;
  activeFlows: number | null;
  totalFlows: number | null;
}

export interface SuricataWatcherStatus {
  sensorName: string;
  configured: boolean;
  evePath: string | null;
  wslDistro: string | null;
  reachable: boolean;
  status: 'healthy' | 'degraded' | 'offline' | 'unconfigured' | 'error';
  initialPositionMode: SuricataInitialPosition;
  backfillBytes: number;
  initializedOffset: boolean;
  lastHeartbeat: string | null;
  lastIngestAt: string | null;
  bytesOffset: number;
  eventsIngested: number;
  statsEventsCount: number;
  ignoredEventsCount: number;
  processingFailures: number;
  eventLagMs: number | null;
  lastError: string | null;
  latestStats: SuricataStatsSnapshot | null;
  lastCorrelatedAt: string | null;
  incidentsCorrelated: number;
  incidentsPersisted: number;
  skippedUnchangedIncidents: number;
  lastCorrelationError: string | null;
  dbPersistence: PersistenceStatus | null;
}

export interface SuricataIngestResult {
  parsedCount: number;
  statsCount: number;
  ignoredCount: number;
  failedLines: number;
  alertsGenerated: number;
  flowsGenerated: number;
  events: NormalizedSuricataEvent[];
  anomalies: CorrelatableEvent[];
  latestStats: SuricataStatsSnapshot | null;
  ignoredEventTypes: string[];
  persistence: {
    suricataEvents: PersistenceStatus;
    anomalies: PersistenceStatus;
    networkFlows: PersistenceStatus;
  };
  parseErrors: string[];
}

export interface PollSuricataOptions {
  evePath?: string;
  initialPosition?: SuricataInitialPosition;
  backfillBytes?: number;
  chunkSizeBytes?: number;
  resumeFromDb?: boolean;
  correlate?: boolean;
}

export interface PollSuricataResponse {
  status: SuricataWatcherStatus;
  ingestResult: SuricataIngestResult | null;
  correlatedIncidents: AttackIncident[];
  correlationPersistence: PersistenceStatus | null;
}

const IP_REQUIRED_EVENT_TYPES = new Set([
  'alert',
  'flow',
  'http',
  'dns',
  'ssh',
  'tls',
  'anomaly',
  'drop',
  'smtp',
  'smb',
  'quic',
  'rdp',
  'dhcp',
]);

const watcherState: SuricataWatcherStatus = {
  sensorName: 'suricata-eve-wsl2',
  configured: false,
  evePath: null,
  wslDistro: null,
  reachable: false,
  status: 'unconfigured',
  initialPositionMode: 'end',
  backfillBytes: 0,
  initializedOffset: false,
  lastHeartbeat: null,
  lastIngestAt: null,
  bytesOffset: 0,
  eventsIngested: 0,
  statsEventsCount: 0,
  ignoredEventsCount: 0,
  processingFailures: 0,
  eventLagMs: null,
  lastError: null,
  latestStats: null,
  lastCorrelatedAt: null,
  incidentsCorrelated: 0,
  incidentsPersisted: 0,
  skippedUnchangedIncidents: 0,
  lastCorrelationError: null,
  dbPersistence: null,
};

let lastFileIno = 0;
let lastTrackedPath: string | null = null;
const persistedIncidentSignatures = new Map<string, string>();

export function resetSuricataWatcherStateForTest() {
  watcherState.configured = false;
  watcherState.evePath = null;
  watcherState.wslDistro = null;
  watcherState.reachable = false;
  watcherState.status = 'unconfigured';
  watcherState.initialPositionMode = 'end';
  watcherState.backfillBytes = 0;
  watcherState.initializedOffset = false;
  watcherState.lastHeartbeat = null;
  watcherState.lastIngestAt = null;
  watcherState.bytesOffset = 0;
  watcherState.eventsIngested = 0;
  watcherState.statsEventsCount = 0;
  watcherState.ignoredEventsCount = 0;
  watcherState.processingFailures = 0;
  watcherState.eventLagMs = null;
  watcherState.lastError = null;
  watcherState.latestStats = null;
  watcherState.lastCorrelatedAt = null;
  watcherState.incidentsCorrelated = 0;
  watcherState.incidentsPersisted = 0;
  watcherState.skippedUnchangedIncidents = 0;
  watcherState.lastCorrelationError = null;
  watcherState.dbPersistence = null;
  lastFileIno = 0;
  lastTrackedPath = null;
  persistedIncidentSignatures.clear();
}

export function resolveConfiguredEvePath(): { evePath: string | null; wslDistro: string | null } {
  loadServerEnv();
  const explicitPath = (process.env.SURICATA_EVE_PATH || '').trim();
  const wslDistro = (process.env.SURICATA_WSL_DISTRO || '').trim() || null;
  const wslEvePath = (process.env.SURICATA_WSL_EVE_PATH || '/var/log/suricata/eve.json').trim();

  if (explicitPath) {
    return { evePath: explicitPath, wslDistro };
  }

  if (wslDistro && process.platform === 'win32') {
    const cleanPosix = wslEvePath.replace(/^\/+/, '').replace(/\//g, '\\');
    return {
      evePath: `\\\\wsl.localhost\\${wslDistro}\\${cleanPosix}`,
      wslDistro,
    };
  }

  return { evePath: null, wslDistro };
}

function resolveInitialPositionConfig(options?: PollSuricataOptions): {
  initialPosition: SuricataInitialPosition;
  backfillBytes: number;
} {
  loadServerEnv();
  const envPos = (process.env.SURICATA_INITIAL_POSITION || '').trim().toLowerCase();
  const initialPosition: SuricataInitialPosition =
    options?.initialPosition ?? (envPos === 'beginning' ? 'beginning' : 'end');

  const rawBackfill =
    options?.backfillBytes ?? Number(process.env.SURICATA_BACKFILL_BYTES || 0);
  const backfillBytes =
    Number.isFinite(rawBackfill) && rawBackfill > 0 ? Math.floor(rawBackfill) : 0;

  return { initialPosition, backfillBytes };
}

function toFiniteNumberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

export function extractSuricataStatsSnapshot(
  raw: Record<string, unknown>
): SuricataStatsSnapshot | null {
  if (raw.event_type !== 'stats') return null;
  const stats = (raw.stats as Record<string, unknown> | undefined) || {};
  const capture = (stats.capture as Record<string, unknown> | undefined) || {};
  const detect = (stats.detect as Record<string, unknown> | undefined) || {};
  const flow = (stats.flow as Record<string, unknown> | undefined) || {};
  const engines = Array.isArray(detect.engines)
    ? (detect.engines as Array<Record<string, unknown>>)
    : [];
  const rulesLoaded = engines.length > 0 ? toFiniteNumberOrNull(engines[0]?.rules_loaded) : null;

  const rawTs = typeof raw.timestamp === 'string' ? raw.timestamp : new Date().toISOString();
  const parsed = new Date(rawTs);
  const timestamp = Number.isNaN(parsed.getTime()) ? new Date().toISOString() : parsed.toISOString();

  return {
    timestamp,
    uptimeSec: toFiniteNumberOrNull(stats.uptime),
    kernelPackets: toFiniteNumberOrNull(capture.kernel_packets),
    kernelDrops: toFiniteNumberOrNull(capture.kernel_drops),
    captureErrors: toFiniteNumberOrNull(capture.errors),
    alertsTotal: toFiniteNumberOrNull(detect.alert),
    rulesLoaded,
    activeFlows: toFiniteNumberOrNull(flow.active),
    totalFlows: toFiniteNumberOrNull(flow.total),
  };
}

function mapSuricataSeverity(rawSeverity: unknown, eventType: string): SeverityLevel {
  if (typeof rawSeverity === 'number') {
    if (rawSeverity <= 1) return 'CRITICAL';
    if (rawSeverity === 2) return 'HIGH';
    if (rawSeverity === 3) return 'MEDIUM';
    return 'LOW';
  }
  if (eventType === 'anomaly') return 'HIGH';
  if (eventType === 'alert') return 'MEDIUM';
  return 'LOW';
}

function resolveAssetLabel(destIp: string, hostField?: unknown): string {
  if (typeof hostField === 'string' && hostField.trim()) {
    return hostField.trim();
  }
  if (destIp.endsWith('.10') || destIp === '10.0.1.10') return 'gateway-01';
  if (destIp.endsWith('.20') || destIp === '10.0.1.20') return 'edge-api-02';
  if (destIp.endsWith('.30') || destIp === '10.0.2.30') return 'auth-service';
  if (destIp.endsWith('.40') || destIp === '10.0.3.40') return 'db-cluster-prod';
  if (destIp.endsWith('.53') || destIp === '10.0.1.53') return 'dns-resolver-04';
  return destIp;
}

function buildPayloadSnippet(raw: Record<string, unknown>, eventType: string): string {
  const http = raw.http as Record<string, unknown> | undefined;
  const dns = raw.dns as Record<string, unknown> | undefined;
  const ssh = raw.ssh as Record<string, unknown> | undefined;
  const tls = raw.tls as Record<string, unknown> | undefined;
  const alert = raw.alert as Record<string, unknown> | undefined;
  const anomaly = raw.anomaly as Record<string, unknown> | undefined;

  if (http) {
    const method = String(http.http_method || 'GET');
    const host = String(http.hostname || '');
    const url = String(http.url || '/');
    const ua = http.http_user_agent ? ` UA: ${String(http.http_user_agent)}` : '';
    return `${method} ${host}${url}${ua}`.trim();
  }
  if (dns) {
    const rrname = String(dns.rrname || dns.query || '');
    const rrtype = String(dns.rrtype || 'A');
    const rcode = dns.rcode ? ` rcode=${String(dns.rcode)}` : '';
    return `DNS ${String(dns.type || 'query')} ${rrtype} ${rrname}${rcode}`.trim();
  }
  if (ssh) {
    const client = (ssh.client as Record<string, unknown> | undefined)?.software_version || 'unknown';
    return `SSH client=${String(client)}`;
  }
  if (tls) {
    return `TLS SNI=${String(tls.sni || 'none')} version=${String(tls.version || 'unknown')}`;
  }
  if (alert) {
    return `[SID:${String(alert.signature_id || '0')}] ${String(alert.signature || 'Suricata Alert')} (${String(alert.category || eventType)})`;
  }
  if (anomaly) {
    return `Protocol anomaly: ${String(anomaly.event || anomaly.type || 'unspecified')}`;
  }
  return `Suricata ${eventType} proto=${String(raw.proto || 'TCP')}`;
}

export function normalizeSuricataEveRecord(
  raw: Record<string, unknown>,
  originType: 'suricata_eve' | 'simulated' = 'suricata_eve'
): NormalizedSuricataEvent | null {
  const eventType = typeof raw.event_type === 'string' ? raw.event_type.trim() : '';
  const srcIp = typeof raw.src_ip === 'string' ? raw.src_ip.trim() : '';
  const destIp = typeof raw.dest_ip === 'string' ? raw.dest_ip.trim() : '';
  if (!eventType || !srcIp || !destIp) {
    return null;
  }

  const rawTs = typeof raw.timestamp === 'string' ? raw.timestamp : new Date().toISOString();
  const parsedDate = new Date(rawTs);
  const eventTimestamp = Number.isNaN(parsedDate.getTime())
    ? new Date().toISOString()
    : parsedDate.toISOString();

  const alert = raw.alert as Record<string, unknown> | undefined;
  const anomaly = raw.anomaly as Record<string, unknown> | undefined;

  const signature =
    typeof alert?.signature === 'string'
      ? alert.signature
      : typeof anomaly?.event === 'string'
      ? anomaly.event
      : undefined;
  const signatureId =
    typeof alert?.signature_id === 'number' ? alert.signature_id : undefined;
  const category =
    typeof alert?.category === 'string'
      ? alert.category
      : typeof anomaly?.type === 'string'
      ? anomaly.type
      : eventType.toUpperCase();
  const action = typeof alert?.action === 'string' ? alert.action : undefined;

  const srcPort = typeof raw.src_port === 'number' ? raw.src_port : undefined;
  const destPort = typeof raw.dest_port === 'number' ? raw.dest_port : undefined;
  const flowId =
    raw.flow_id !== undefined && raw.flow_id !== null ? String(raw.flow_id) : undefined;
  const proto = typeof raw.proto === 'string' ? raw.proto.toUpperCase() : 'TCP';
  const appProto = typeof raw.app_proto === 'string' ? raw.app_proto : undefined;
  const severity = mapSuricataSeverity(alert?.severity, eventType);
  const asset = resolveAssetLabel(destIp, raw.host);

  const dedupeMaterial = [
    eventTimestamp,
    eventType,
    flowId || '',
    srcIp,
    srcPort ?? '',
    destIp,
    destPort ?? '',
    signatureId ?? '',
    signature || '',
  ].join('|');
  const dedupeKey = crypto.createHash('sha256').update(dedupeMaterial).digest('hex');

  return {
    id: `eve-${dedupeKey.slice(0, 16)}`,
    dedupeKey,
    eventTimestamp,
    eventType,
    flowId,
    srcIp,
    srcPort,
    destIp,
    destPort,
    proto,
    appProto,
    severity,
    signature,
    signatureId,
    category,
    action,
    asset,
    originType,
    rawEve: raw,
  };
}

export function suricataEventToCorrelatableAnomaly(
  ev: NormalizedSuricataEvent
): CorrelatableEvent | null {
  const isAlertLike =
    ev.eventType === 'alert' ||
    ev.eventType === 'anomaly' ||
    (ev.eventType === 'dns' && ev.severity !== 'LOW') ||
    (ev.eventType === 'ssh' && ev.destPort === 22);

  if (!isAlertLike) return null;

  const timePart = ev.eventTimestamp.slice(11, 19) || '00:00:00';
  return {
    id: ev.id,
    severity: ev.severity,
    event: ev.signature || `Suricata ${ev.eventType.toUpperCase()} Detection`,
    ip: ev.srcIp,
    destIp: ev.destIp,
    asset: ev.asset,
    timestamp: timePart,
    observedAtIso: ev.eventTimestamp,
    status: ev.action === 'blocked' || ev.action === 'drop' ? 'MITIGATED' : 'UNREVIEWED',
    confidence: null, // Suricata signature match is rule-based, not an ML probability
    payloadSnippet: buildPayloadSnippet(ev.rawEve, ev.eventType),
    geoOrigin: 'External / Suricata Sensor',
    attackVector: ev.category || ev.eventType,
    sourceType: ev.originType,
    srcPort: ev.srcPort,
    destPort: ev.destPort,
    proto: ev.proto,
    category: ev.category,
    flowId: ev.flowId,
  };
}

export function parseSuricataEveInput(
  input: { eveJsonLines?: string; events?: unknown[] },
  originType: 'suricata_eve' | 'simulated' = 'suricata_eve'
): {
  events: NormalizedSuricataEvent[];
  statsCount: number;
  latestStats: SuricataStatsSnapshot | null;
  ignoredCount: number;
  ignoredEventTypes: string[];
  parseErrors: string[];
} {
  const rawObjects: unknown[] = [];
  const parseErrors: string[] = [];

  if (typeof input.eveJsonLines === 'string') {
    const lines = input.eveJsonLines
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);

    for (let i = 0; i < lines.length; i += 1) {
      try {
        const parsed = JSON.parse(lines[i]);
        rawObjects.push(parsed);
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : 'Invalid JSON';
        parseErrors.push(`Line ${i + 1}: ${msg}`);
      }
    }
  }

  if (Array.isArray(input.events)) {
    rawObjects.push(...input.events);
  }

  const normalized: NormalizedSuricataEvent[] = [];
  let statsCount = 0;
  let latestStats: SuricataStatsSnapshot | null = null;
  let ignoredCount = 0;
  const ignoredTypesSet = new Set<string>();

  for (let i = 0; i < rawObjects.length; i += 1) {
    const item = rawObjects[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      parseErrors.push(`Record ${i + 1}: Expected EVE JSON object.`);
      continue;
    }

    const raw = item as Record<string, unknown>;
    const eventType = typeof raw.event_type === 'string' ? raw.event_type.trim() : '';

    if (!eventType) {
      parseErrors.push(`Record ${i + 1}: Missing required Suricata EVE field event_type.`);
      continue;
    }

    // 1. Handle Suricata stats heartbeats cleanly without counting as errors
    if (eventType === 'stats') {
      const snap = extractSuricataStatsSnapshot(raw);
      if (snap) {
        statsCount += 1;
        latestStats = snap;
      }
      continue;
    }

    // 2. Check IP tuple presence
    const hasSrcIp = typeof raw.src_ip === 'string' && raw.src_ip.trim().length > 0;
    const hasDestIp = typeof raw.dest_ip === 'string' && raw.dest_ip.trim().length > 0;

    if (!hasSrcIp || !hasDestIp) {
      if (IP_REQUIRED_EVENT_TYPES.has(eventType)) {
        parseErrors.push(
          `Record ${i + 1} (${eventType}): Missing required IP fields (src_ip, dest_ip).`
        );
      } else {
        // Valid non-IP / unsupported Suricata event type (e.g. engine, fileinfo without tuple, etc.)
        ignoredCount += 1;
        ignoredTypesSet.add(eventType);
      }
      continue;
    }

    const ev = normalizeSuricataEveRecord(raw, originType);
    if (ev) {
      normalized.push(ev);
    }
  }

  return {
    events: normalized,
    statsCount,
    latestStats,
    ignoredCount,
    ignoredEventTypes: Array.from(ignoredTypesSet),
    parseErrors,
  };
}

async function persistSensorHealthSnapshot(): Promise<PersistenceStatus> {
  const { writeClient } = getSupabaseClients();
  if (!writeClient) {
    return missingWriteClientStatus();
  }

  const { error } = await writeClient.from('sensor_health').upsert(
    {
      sensor_name: watcherState.sensorName,
      sensor_type: 'suricata_eve',
      status: watcherState.status,
      last_heartbeat: watcherState.lastHeartbeat,
      events_ingested: watcherState.eventsIngested,
      processing_failures: watcherState.processingFailures,
      event_lag_ms: watcherState.eventLagMs,
      last_error: watcherState.lastError,
      details: {
        configured: watcherState.configured,
        evePath: watcherState.evePath,
        wslDistro: watcherState.wslDistro,
        reachable: watcherState.reachable,
        bytesOffset: watcherState.bytesOffset,
        fileIno: lastFileIno,
        initialPositionMode: watcherState.initialPositionMode,
        backfillBytes: watcherState.backfillBytes,
        statsEventsCount: watcherState.statsEventsCount,
        ignoredEventsCount: watcherState.ignoredEventsCount,
        latestStats: watcherState.latestStats,
        lastCorrelatedAt: watcherState.lastCorrelatedAt,
        incidentsCorrelated: watcherState.incidentsCorrelated,
        incidentsPersisted: watcherState.incidentsPersisted,
        skippedUnchangedIncidents: watcherState.skippedUnchangedIncidents,
      },
      updated_at: new Date().toISOString(),
    },
    { onConflict: 'sensor_name' }
  );

  if (error) {
    return formatSupabaseError(error, 'Failed to persist sensor_health');
  }

  return { persisted: true, target: 'supabase', recordsWritten: 1 };
}

export async function correlateAndPersistSuricataAnomalies(
  newAnomalies: CorrelatableEvent[]
): Promise<{
  incidents: AttackIncident[];
  persistence: PersistenceStatus | null;
  skippedUnchanged: number;
}> {
  if (newAnomalies.length === 0) {
    return { incidents: [], persistence: null, skippedUnchanged: 0 };
  }

  const { readClient } = getSupabaseClients();
  const mergedById = new Map<string, CorrelatableEvent>();

  // Load recent anomalies (last 30 minutes) from Supabase for cross-poll chain correlation
  if (readClient) {
    const windowCutoff = new Date(Date.now() - 30 * 60 * 1000).toISOString();
    const { data, error } = await readClient
      .from('anomalies')
      .select('*')
      .gte('observed_at', windowCutoff)
      .order('observed_at', { ascending: false })
      .limit(100);

    if (!error && Array.isArray(data)) {
      for (const row of data) {
        mergedById.set(row.id, {
          id: row.id,
          severity: row.severity,
          event: row.event,
          ip: row.ip,
          asset: row.asset,
          timestamp: row.timestamp,
          observedAtIso: row.observed_at || row.created_at || new Date().toISOString(),
          status: row.status,
          confidence:
            row.confidence !== null && row.confidence !== undefined
              ? Number(row.confidence)
              : null,
          payloadSnippet: row.payload_snippet || '',
          geoOrigin: row.geo_origin || 'Unknown',
          cveId: row.cve_id || undefined,
          attackVector: row.attack_vector || undefined,
          sourceType: row.source_type || 'suricata_eve',
          srcPort: row.src_port || undefined,
          destPort: row.dest_port || undefined,
          proto: row.proto || undefined,
        });
      }
    }
  }

  for (const anom of newAnomalies) {
    mergedById.set(anom.id, anom);
  }

  const allIncidents = buildAttackIncidents(Array.from(mergedById.values()));
  const newIds = new Set(newAnomalies.map((a) => a.id));

  // Filter to incidents touched by newly ingested anomalies and skip unchanged signatures
  const touchedIncidents = allIncidents.filter((inc) =>
    inc.timeline.some((t) => newIds.has(t.eventId))
  );

  const incidentsToWrite: AttackIncident[] = [];
  let skippedUnchanged = 0;

  for (const inc of touchedIncidents) {
    const signature = `${inc.eventCount}|${inc.lastSeen}|${inc.status}|${inc.correlationScore}`;
    if (persistedIncidentSignatures.get(inc.id) === signature) {
      skippedUnchanged += 1;
    } else {
      incidentsToWrite.push(inc);
    }
  }

  let persistence: PersistenceStatus | null = null;
  if (incidentsToWrite.length > 0) {
    persistence = await persistAttackIncidents(incidentsToWrite);
    if (persistence.persisted) {
      for (const inc of incidentsToWrite) {
        const signature = `${inc.eventCount}|${inc.lastSeen}|${inc.status}|${inc.correlationScore}`;
        persistedIncidentSignatures.set(inc.id, signature);
      }
      watcherState.incidentsPersisted += incidentsToWrite.length;
      watcherState.lastCorrelationError = null;
    } else {
      watcherState.lastCorrelationError = persistence.error || 'Failed to persist correlated incidents.';
    }
  } else {
    persistence = { persisted: true, target: 'supabase', recordsWritten: 0 };
  }

  watcherState.lastCorrelatedAt = new Date().toISOString();
  watcherState.incidentsCorrelated += touchedIncidents.length;
  watcherState.skippedUnchangedIncidents += skippedUnchanged;

  return {
    incidents: touchedIncidents,
    persistence,
    skippedUnchanged,
  };
}

export async function ingestSuricataEvePayload(
  input: { eveJsonLines?: string; events?: unknown[] },
  originType: 'suricata_eve' | 'simulated' = 'suricata_eve'
): Promise<SuricataIngestResult> {
  const {
    events,
    statsCount,
    latestStats,
    ignoredCount,
    ignoredEventTypes,
    parseErrors,
  } = parseSuricataEveInput(input, originType);

  watcherState.lastHeartbeat = new Date().toISOString();
  watcherState.statsEventsCount += statsCount;
  watcherState.ignoredEventsCount += ignoredCount;
  watcherState.processingFailures += parseErrors.length;

  if (latestStats) {
    watcherState.latestStats = latestStats;
  }
  if (parseErrors.length > 0) {
    watcherState.lastError = parseErrors[0];
  } else if (statsCount > 0 || events.length > 0 || ignoredCount > 0) {
    watcherState.lastError = null;
  }

  const anomalies = events
    .map(suricataEventToCorrelatableAnomaly)
    .filter((a): a is CorrelatableEvent => a !== null);

  const flowEvents = events.filter((e) => e.eventType === 'flow');

  if (events.length > 0) {
    const newestMs = Math.max(...events.map((e) => new Date(e.eventTimestamp).getTime()));
    if (!Number.isNaN(newestMs)) {
      watcherState.eventLagMs = Math.max(0, Date.now() - newestMs);
    }
    watcherState.lastIngestAt = new Date().toISOString();
    watcherState.eventsIngested += events.length;
  }

  const { writeClient } = getSupabaseClients();
  let suricataPersistence: PersistenceStatus;
  let anomalyPersistence: PersistenceStatus;
  let flowPersistence: PersistenceStatus;

  if (!writeClient) {
    const missing = missingWriteClientStatus();
    suricataPersistence = missing;
    anomalyPersistence = missing;
    flowPersistence = missing;
    watcherState.dbPersistence = missing;
  } else {
    if (events.length > 0) {
      const { error } = await writeClient.from('suricata_events').upsert(
        events.map((e) => ({
          id: e.id,
          dedupe_key: e.dedupeKey,
          event_timestamp: e.eventTimestamp,
          event_type: e.eventType,
          flow_id: e.flowId ?? null,
          src_ip: e.srcIp,
          src_port: e.srcPort ?? null,
          dest_ip: e.destIp,
          dest_port: e.destPort ?? null,
          proto: e.proto,
          app_proto: e.appProto ?? null,
          severity: e.severity,
          signature: e.signature ?? null,
          signature_id: e.signatureId ?? null,
          category: e.category ?? null,
          action: e.action ?? null,
          asset: e.asset,
          origin_type: e.originType,
          raw_eve: e.rawEve,
        })),
        { onConflict: 'dedupe_key' }
      );
      suricataPersistence = error
        ? formatSupabaseError(error, 'Failed to persist suricata_events')
        : { persisted: true, target: 'supabase', recordsWritten: events.length };
    } else {
      suricataPersistence = { persisted: true, target: 'supabase', recordsWritten: 0 };
    }

    if (anomalies.length > 0) {
      const { error } = await writeClient.from('anomalies').upsert(
        anomalies.map((a) => ({
          id: a.id,
          severity: a.severity,
          event: a.event,
          ip: a.ip,
          asset: a.asset,
          timestamp: a.timestamp,
          status: a.status,
          confidence: a.confidence ?? 0,
          payload_snippet: a.payloadSnippet,
          geo_origin: a.geoOrigin,
          cve_id: a.cveId ?? null,
          attack_vector: a.attackVector ?? null,
          source_type: a.sourceType,
          src_port: a.srcPort ?? null,
          dest_port: a.destPort ?? null,
          proto: a.proto ?? null,
          suricata_event_id: a.id,
          observed_at: a.observedAtIso,
        })),
        { onConflict: 'id' }
      );
      anomalyPersistence = error
        ? formatSupabaseError(error, 'Failed to persist anomalies')
        : { persisted: true, target: 'supabase', recordsWritten: anomalies.length };
    } else {
      anomalyPersistence = { persisted: true, target: 'supabase', recordsWritten: 0 };
    }

    if (flowEvents.length > 0) {
      const { error } = await writeClient.from('network_flows').upsert(
        flowEvents.map((e) => {
          const flowObj = (e.rawEve.flow as Record<string, unknown> | undefined) || {};
          const bytes =
            Number(flowObj.bytes_toserver || 0) + Number(flowObj.bytes_toclient || 0);
          const packets =
            Number(flowObj.pkts_toserver || 0) + Number(flowObj.pkts_toclient || 0);
          return {
            id: `fl-${e.dedupeKey.slice(0, 14)}`,
            dedupe_key: e.dedupeKey,
            source_ip: e.srcIp,
            dest_ip: e.destIp,
            source_port: e.srcPort ?? null,
            dest_port: e.destPort ?? 0,
            protocol: (e.appProto || e.proto || 'TCP').toUpperCase(),
            bytes,
            packets,
            node: e.asset,
            status: e.action === 'drop' ? 'DROPPED' : 'ESTABLISHED',
            flow_id: e.flowId ?? null,
            source_type: e.originType,
            recorded_at: e.eventTimestamp,
          };
        }),
        { onConflict: 'dedupe_key' }
      );
      flowPersistence = error
        ? formatSupabaseError(error, 'Failed to persist network_flows')
        : { persisted: true, target: 'supabase', recordsWritten: flowEvents.length };
    } else {
      flowPersistence = { persisted: true, target: 'supabase', recordsWritten: 0 };
    }

    watcherState.dbPersistence =
      !suricataPersistence.persisted
        ? suricataPersistence
        : !anomalyPersistence.persisted
        ? anomalyPersistence
        : !flowPersistence.persisted
        ? flowPersistence
        : suricataPersistence;

    await persistSensorHealthSnapshot().catch(() => undefined);
  }

  return {
    parsedCount: events.length,
    statsCount,
    ignoredCount,
    failedLines: parseErrors.length,
    alertsGenerated: anomalies.length,
    flowsGenerated: flowEvents.length,
    events,
    anomalies,
    latestStats,
    ignoredEventTypes,
    persistence: {
      suricataEvents: suricataPersistence,
      anomalies: anomalyPersistence,
      networkFlows: flowPersistence,
    },
    parseErrors,
  };
}

async function computeSafeInitialOffset(
  handle: fs.FileHandle,
  fileSize: number,
  fileIno: number,
  resolvedPath: string,
  initialPosition: SuricataInitialPosition,
  backfillBytes: number,
  resumeFromDb: boolean
): Promise<number> {
  // 1. Optional safe resume from persisted sensor_health offset if same file & not rotated
  if (resumeFromDb) {
    const { readClient } = getSupabaseClients();
    if (readClient) {
      const { data, error } = await readClient
        .from('sensor_health')
        .select('details')
        .eq('sensor_name', watcherState.sensorName)
        .maybeSingle();

      if (!error && data?.details && typeof data.details === 'object') {
        const details = data.details as Record<string, unknown>;
        const savedPath = typeof details.evePath === 'string' ? details.evePath : null;
        const savedOffset = typeof details.bytesOffset === 'number' ? details.bytesOffset : -1;
        const savedIno = typeof details.fileIno === 'number' ? details.fileIno : 0;
        const sameIno = savedIno === 0 || fileIno === 0 || savedIno === fileIno;

        if (savedPath === resolvedPath && sameIno && savedOffset >= 0 && savedOffset <= fileSize) {
          return savedOffset;
        }
      }
    }
  }

  // 2. Explicit full historical backfill mode
  if (initialPosition === 'beginning') {
    return 0;
  }

  // 3. Default safe 'end' mode (or bounded tail backfill aligned to newline)
  if (backfillBytes <= 0 || fileSize === 0) {
    return fileSize;
  }

  const approxStart = Math.max(0, fileSize - backfillBytes);
  if (approxStart === 0) {
    return 0;
  }

  // Align forward to the next newline boundary so we never split a JSON line
  const probeLen = Math.min(64 * 1024, fileSize - approxStart);
  const probeBuf = Buffer.alloc(probeLen);
  const { bytesRead } = await handle.read(probeBuf, 0, probeLen, approxStart);
  const nlIndex = probeBuf.subarray(0, bytesRead).indexOf(0x0a); // '\n'
  if (nlIndex === -1) {
    return fileSize;
  }
  return approxStart + nlIndex + 1;
}

export async function pollConfiguredSuricataEveFile(
  options?: PollSuricataOptions
): Promise<PollSuricataResponse> {
  const configured = resolveConfiguredEvePath();
  const evePath = options?.evePath ?? configured.evePath;
  const wslDistro = configured.wslDistro;
  const { initialPosition, backfillBytes } = resolveInitialPositionConfig(options);
  const chunkSizeBytes = Math.max(1024, options?.chunkSizeBytes ?? 2 * 1024 * 1024);
  const resumeFromDb = options?.resumeFromDb ?? true;
  const shouldCorrelate = options?.correlate ?? true;

  watcherState.evePath = evePath;
  watcherState.wslDistro = wslDistro;
  watcherState.configured = Boolean(evePath);
  watcherState.initialPositionMode = initialPosition;
  watcherState.backfillBytes = backfillBytes;
  watcherState.lastHeartbeat = new Date().toISOString();

  if (!evePath) {
    watcherState.reachable = false;
    watcherState.status = 'unconfigured';
    watcherState.lastError =
      'SURICATA_EVE_PATH (or SURICATA_WSL_DISTRO) is not configured. HTTP ingestion at POST /api/suricata/eve remains available.';
    await persistSensorHealthSnapshot().catch(() => undefined);
    return {
      status: { ...watcherState },
      ingestResult: null,
      correlatedIncidents: [],
      correlationPersistence: null,
    };
  }

  try {
    const resolved = evePath.startsWith('\\\\') ? evePath : path.resolve(evePath);
    if (lastTrackedPath !== resolved) {
      lastTrackedPath = resolved;
      watcherState.initializedOffset = false;
      watcherState.bytesOffset = 0;
      lastFileIno = 0;
    }

    const stat = await fs.stat(resolved);
    watcherState.reachable = true;

    const handle = await fs.open(resolved, 'r');
    try {
      if (!watcherState.initializedOffset) {
        watcherState.bytesOffset = await computeSafeInitialOffset(
          handle,
          stat.size,
          stat.ino,
          resolved,
          initialPosition,
          backfillBytes,
          resumeFromDb
        );
        watcherState.initializedOffset = true;
        lastFileIno = stat.ino;
      } else {
        const rotatedByInode = lastFileIno !== 0 && stat.ino !== 0 && stat.ino !== lastFileIno;
        const truncated = stat.size < watcherState.bytesOffset;
        if (rotatedByInode || truncated) {
          watcherState.bytesOffset = 0;
        }
        lastFileIno = stat.ino;
      }

      if (stat.size <= watcherState.bytesOffset) {
        watcherState.status = 'healthy';
        watcherState.lastError = null;
        await persistSensorHealthSnapshot().catch(() => undefined);
        return {
          status: { ...watcherState },
          ingestResult: null,
          correlatedIncidents: [],
          correlationPersistence: null,
        };
      }

      const bytesToRead = Math.min(stat.size - watcherState.bytesOffset, chunkSizeBytes);
      const buffer = Buffer.alloc(bytesToRead);
      const { bytesRead } = await handle.read(buffer, 0, bytesToRead, watcherState.bytesOffset);
      const readSlice = buffer.subarray(0, bytesRead);
      const lastNewlineByte = readSlice.lastIndexOf(0x0a); // '\n'

      if (lastNewlineByte === -1) {
        // Incomplete line at EOF: wait for next poll unless a single line exceeds chunkSizeBytes
        if (bytesRead >= chunkSizeBytes && stat.size > watcherState.bytesOffset + bytesRead) {
          watcherState.bytesOffset += bytesRead;
          watcherState.processingFailures += 1;
          watcherState.lastError = `Oversized Suricata EVE line exceeded ${chunkSizeBytes} bytes without newline.`;
          watcherState.status = 'degraded';
        } else {
          watcherState.status = 'healthy';
        }
        await persistSensorHealthSnapshot().catch(() => undefined);
        return {
          status: { ...watcherState },
          ingestResult: null,
          correlatedIncidents: [],
          correlationPersistence: null,
        };
      }

      const completeBytes = readSlice.subarray(0, lastNewlineByte + 1);
      const completeText = completeBytes.toString('utf8');
      watcherState.bytesOffset += completeBytes.length;

      if (!completeText.trim()) {
        watcherState.status = 'healthy';
        await persistSensorHealthSnapshot().catch(() => undefined);
        return {
          status: { ...watcherState },
          ingestResult: null,
          correlatedIncidents: [],
          correlationPersistence: null,
        };
      }

      const ingestResult = await ingestSuricataEvePayload(
        { eveJsonLines: completeText },
        'suricata_eve'
      );

      let correlatedIncidents: AttackIncident[] = [];
      let correlationPersistence: PersistenceStatus | null = null;

      if (shouldCorrelate && ingestResult.anomalies.length > 0) {
        const corrResult = await correlateAndPersistSuricataAnomalies(ingestResult.anomalies);
        correlatedIncidents = corrResult.incidents;
        correlationPersistence = corrResult.persistence;
      }

      const hasDbError =
        !ingestResult.persistence.suricataEvents.persisted ||
        !ingestResult.persistence.anomalies.persisted ||
        !ingestResult.persistence.networkFlows.persisted ||
        (correlationPersistence ? !correlationPersistence.persisted : false);

      watcherState.status =
        ingestResult.failedLines > 0 || hasDbError ? 'degraded' : 'healthy';

      await persistSensorHealthSnapshot().catch(() => undefined);

      return {
        status: { ...watcherState },
        ingestResult,
        correlatedIncidents,
        correlationPersistence,
      };
    } finally {
      await handle.close();
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : 'Unable to access EVE JSON path';
    watcherState.reachable = false;
    watcherState.status = 'error';
    watcherState.lastError = `Failed reading Suricata EVE file (${evePath}): ${msg}`;
    await persistSensorHealthSnapshot().catch(() => undefined);
    return {
      status: { ...watcherState },
      ingestResult: null,
      correlatedIncidents: [],
      correlationPersistence: null,
    };
  }
}

export async function getSuricataWatcherStatus(): Promise<SuricataWatcherStatus> {
  const { evePath, wslDistro } = resolveConfiguredEvePath();
  const { initialPosition, backfillBytes } = resolveInitialPositionConfig();
  watcherState.evePath = evePath;
  watcherState.wslDistro = wslDistro;
  watcherState.configured = Boolean(evePath);
  watcherState.initialPositionMode = initialPosition;
  watcherState.backfillBytes = backfillBytes;

  if (evePath) {
    try {
      await fs.access(evePath.startsWith('\\\\') ? evePath : path.resolve(evePath));
      watcherState.reachable = true;
      if (watcherState.status === 'unconfigured' || watcherState.status === 'error') {
        watcherState.status = 'healthy';
        watcherState.lastError = null;
      }
    } catch (err: unknown) {
      watcherState.reachable = false;
      watcherState.status = 'error';
      watcherState.lastError =
        err instanceof Error ? err.message : `Cannot access ${evePath}`;
    }
  } else {
    watcherState.status = 'unconfigured';
  }

  return { ...watcherState };
}

let pollTimer: NodeJS.Timeout | null = null;

export function startSuricataBackgroundPoller() {
  loadServerEnv();
  const { evePath } = resolveConfiguredEvePath();
  if (!evePath || pollTimer) return;
  const intervalMs = Math.max(2000, Number(process.env.SURICATA_POLL_INTERVAL_MS || 5000));
  pollTimer = setInterval(() => {
    void pollConfiguredSuricataEveFile();
  }, intervalMs);
  pollTimer.unref?.();
}
