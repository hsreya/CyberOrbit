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
  /** When Suricata last wrote to its log (not when we last polled). */
  lastSensorActivityAt: string | null;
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
  duplicateCount: number;
  rejectedRows: number;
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
  lastSensorActivityAt: null,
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
  watcherState.lastSensorActivityAt = null;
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

function isPrivateIp(ip: string): boolean {
  return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|f[cd][0-9a-f]{2}:|fe80:)/i.test(ip);
}

/** The asset is the host on our side of the connection, always shown by its observed address. */
function resolveAssetLabel(srcIp: string, destIp: string): string {
  return !isPrivateIp(destIp) && isPrivateIp(srcIp) ? srcIp : destIp;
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
  const asset = resolveAssetLabel(srcIp, destIp);

  // Hash the full record: distinct events can share a flow and the same millisecond.
  const dedupeMaterial = `${originType}|${JSON.stringify(raw)}`;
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
    ev.eventType === 'drop';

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
    geoOrigin: 'Unknown', // no GeoIP lookup until Phase 3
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

  if (!watcherState.initializedOffset) {
    // The position is not known yet. Report the problem without erasing the saved position.
    const { error } = await writeClient
      .from('sensor_health')
      .update({
        status: watcherState.status,
        last_error: watcherState.lastError,
        updated_at: new Date().toISOString(),
      })
      .eq('sensor_name', watcherState.sensorName);
    return error
      ? formatSupabaseError(error, 'Failed to persist sensor_health')
      : { persisted: true, target: 'supabase' };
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
        lastSensorActivityAt: watcherState.lastSensorActivityAt,
        lastIngestAt: watcherState.lastIngestAt,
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

const WRITE_CHUNK_ROWS = 200;

/** SQLSTATE classes 21/22/23: the row itself is unacceptable, so retrying can never succeed. */
function isRowDataError(code: string | undefined): boolean {
  return /^2[123][0-9A-Z]{3}$/.test(code || '');
}

/**
 * Inserts rows, leaving existing ones untouched so a re-read never resets an analyst's status.
 * If the database rejects a chunk for bad data, rows are retried singly and only bad ones skipped.
 */
async function insertNewRows(
  table: string,
  rows: Array<Record<string, unknown>>,
  onConflict: string
): Promise<{ status: PersistenceStatus; rejected: number }> {
  const { writeClient } = getSupabaseClients();
  if (!writeClient) return { status: missingWriteClientStatus(), rejected: 0 };

  const options = { onConflict, ignoreDuplicates: true };
  let rejected = 0;
  for (let i = 0; i < rows.length; i += WRITE_CHUNK_ROWS) {
    const chunk = rows.slice(i, i + WRITE_CHUNK_ROWS);
    const { error } = await writeClient.from(table).upsert(chunk, options);
    if (!error) continue;
    if (!isRowDataError(error.code)) {
      return { status: formatSupabaseError(error, `Failed to persist ${table}`), rejected };
    }
    for (const row of chunk) {
      const { error: rowError } = await writeClient.from(table).upsert([row], options);
      if (!rowError) continue;
      if (!isRowDataError(rowError.code)) {
        return { status: formatSupabaseError(rowError, `Failed to persist ${table}`), rejected };
      }
      rejected += 1;
      console.warn(`[suricata] ${table} rejected row ${String(row.id)}: ${rowError.message}`);
    }
  }
  return {
    status: { persisted: true, target: 'supabase', recordsWritten: rows.length - rejected },
    rejected,
  };
}

/** Parses and stores EVE records. Does not touch collector state, so HTTP uploads cannot skew sensor health. */
export async function ingestSuricataEvePayload(
  input: { eveJsonLines?: string; events?: unknown[] },
  originType: 'suricata_eve' | 'simulated' = 'suricata_eve'
): Promise<SuricataIngestResult> {
  const parsed = parseSuricataEveInput(input, originType);

  // Postgres rejects a whole batch that contains the same conflict key twice.
  const events = Array.from(new Map(parsed.events.map((e) => [e.dedupeKey, e])).values());
  const anomalies = events
    .map(suricataEventToCorrelatableAnomaly)
    .filter((a): a is CorrelatableEvent => a !== null);
  const flowEvents = events.filter((e) => e.eventType === 'flow');

  const eventWrite = await insertNewRows(
    'suricata_events',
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
    'dedupe_key'
  );

  const anomalyWrite = await insertNewRows(
    'anomalies',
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
    'id'
  );

  const flowWrite = await insertNewRows(
    'network_flows',
    flowEvents.map((e) => {
      const flow = (e.rawEve.flow as Record<string, unknown> | undefined) || {};
      return {
        id: `fl-${e.dedupeKey.slice(0, 14)}`,
        dedupe_key: e.dedupeKey,
        source_ip: e.srcIp,
        dest_ip: e.destIp,
        source_port: e.srcPort ?? null,
        dest_port: e.destPort ?? 0,
        protocol: (e.appProto && e.appProto !== 'failed' ? e.appProto : e.proto).toUpperCase(),
        bytes: Number(flow.bytes_toserver || 0) + Number(flow.bytes_toclient || 0),
        packets: Number(flow.pkts_toserver || 0) + Number(flow.pkts_toclient || 0),
        node: e.asset,
        status: String(flow.action === 'drop' ? 'dropped' : flow.state || 'unknown').toUpperCase(),
        flow_id: e.flowId ?? null,
        source_type: e.originType,
        recorded_at: e.eventTimestamp,
      };
    }),
    'dedupe_key'
  );

  return {
    parsedCount: events.length,
    duplicateCount: parsed.events.length - events.length,
    rejectedRows: eventWrite.rejected + anomalyWrite.rejected + flowWrite.rejected,
    statsCount: parsed.statsCount,
    ignoredCount: parsed.ignoredCount,
    failedLines: parsed.parseErrors.length,
    alertsGenerated: anomalies.length,
    flowsGenerated: flowEvents.length,
    events,
    anomalies,
    latestStats: parsed.latestStats,
    ignoredEventTypes: parsed.ignoredEventTypes,
    persistence: {
      suricataEvents: eventWrite.status,
      anomalies: anomalyWrite.status,
      networkFlows: flowWrite.status,
    },
    parseErrors: parsed.parseErrors,
  };
}

async function readSensorHealthRow() {
  const { readClient } = getSupabaseClients();
  if (!readClient) return null;
  const { data, error } = await readClient
    .from('sensor_health')
    .select('*')
    .eq('sensor_name', watcherState.sensorName)
    .maybeSingle();
  if (error) throw new Error(`Could not read saved collector position: ${error.message}`);
  return data;
}

async function computeInitialOffset(
  handle: fs.FileHandle,
  fileSize: number,
  fileIno: number,
  resolvedPath: string,
  initialPosition: SuricataInitialPosition,
  backfillBytes: number,
  resumeFromDb: boolean
): Promise<number> {
  // 1. Resume the saved position. A read failure throws, so we retry instead of skipping events.
  const saved = resumeFromDb ? await readSensorHealthRow() : null;
  const details = (saved?.details || {}) as Record<string, unknown>;
  if (details.evePath === resolvedPath && typeof details.bytesOffset === 'number') {
    watcherState.eventsIngested = Number(saved?.events_ingested || 0);
    const savedIno = typeof details.fileIno === 'number' ? details.fileIno : 0;
    const sameFile = savedIno === 0 || fileIno === 0 || savedIno === fileIno;
    // Rotated or truncated while we were stopped: everything in the current file is new.
    return sameFile && details.bytesOffset <= fileSize ? details.bytesOffset : 0;
  }

  // 2. First run on this file.
  if (initialPosition === 'beginning') return 0;
  if (backfillBytes <= 0) return fileSize;
  const approxStart = Math.max(0, fileSize - backfillBytes);
  if (approxStart === 0) return 0;

  // Align forward to the next newline so a JSON line is never split.
  const probe = Buffer.alloc(Math.min(64 * 1024, fileSize - approxStart));
  const { bytesRead } = await handle.read(probe, 0, probe.length, approxStart);
  const newline = probe.subarray(0, bytesRead).indexOf(0x0a);
  return newline === -1 ? fileSize : approxStart + newline + 1;
}

function staleAfterMs(): number {
  // Suricata writes a stats record every 8 seconds by default, even with no traffic.
  const configured = Number(process.env.SURICATA_STALE_AFTER_MS);
  return Number.isFinite(configured) && configured >= 10_000 ? configured : 60_000;
}

/** Sets status from evidence: is the log readable, are writes landing, and is Suricata still writing? */
function updateHealth(problem: string | null) {
  const last = watcherState.lastSensorActivityAt ? Date.parse(watcherState.lastSensorActivityAt) : NaN;
  const silent = !(Date.now() - last <= staleAfterMs());
  if (problem) {
    watcherState.status = 'degraded';
    watcherState.lastError = problem;
  } else if (silent) {
    watcherState.status = 'offline';
    watcherState.lastError = `Suricata has written nothing since ${watcherState.lastSensorActivityAt ?? 'startup'}. Check that Ubuntu and the suricata service are running.`;
  } else {
    watcherState.status = 'healthy';
    watcherState.lastError = null;
  }
}

let pollInFlight: Promise<PollSuricataResponse> | null = null;

/** Only one poll runs at a time; overlapping callers share its result. */
export function pollConfiguredSuricataEveFile(
  options?: PollSuricataOptions
): Promise<PollSuricataResponse> {
  if (!pollInFlight) {
    pollInFlight = pollOnce(options).finally(() => {
      pollInFlight = null;
    });
  }
  return pollInFlight;
}

async function pollOnce(options?: PollSuricataOptions): Promise<PollSuricataResponse> {
  const configured = resolveConfiguredEvePath();
  const evePath = options?.evePath ?? configured.evePath;
  const { initialPosition, backfillBytes } = resolveInitialPositionConfig(options);
  const chunkSizeBytes = Math.max(1024, options?.chunkSizeBytes ?? 2 * 1024 * 1024);

  let ingestResult: SuricataIngestResult | null = null;
  let correlatedIncidents: AttackIncident[] = [];
  let correlationPersistence: PersistenceStatus | null = null;
  const respond = async (): Promise<PollSuricataResponse> => {
    // An unconfigured host must not overwrite the health of the machine that runs the sensor.
    if (evePath) await persistSensorHealthSnapshot().catch(() => undefined);
    return { status: { ...watcherState }, ingestResult, correlatedIncidents, correlationPersistence };
  };

  watcherState.evePath = evePath;
  watcherState.wslDistro = configured.wslDistro;
  watcherState.configured = Boolean(evePath);
  watcherState.initialPositionMode = initialPosition;
  watcherState.backfillBytes = backfillBytes;

  if (!evePath) {
    watcherState.reachable = false;
    watcherState.status = 'unconfigured';
    watcherState.lastError =
      'SURICATA_EVE_PATH (or SURICATA_WSL_DISTRO) is not configured. HTTP ingestion at POST /api/suricata/eve remains available.';
    return respond();
  }

  let handle: fs.FileHandle | null = null;
  try {
    const resolved = evePath.startsWith('\\\\') ? evePath : path.resolve(evePath);
    if (lastTrackedPath !== resolved) {
      lastTrackedPath = resolved;
      watcherState.initializedOffset = false;
      watcherState.bytesOffset = 0;
      lastFileIno = 0;
    }

    let size: number;
    let ino: number;
    try {
      handle = await fs.open(resolved, 'r');
      const stat = await handle.stat();
      size = stat.size;
      ino = stat.ino;
      watcherState.lastSensorActivityAt = new Date(stat.mtimeMs).toISOString();
      watcherState.lastHeartbeat = watcherState.lastSensorActivityAt;
      watcherState.reachable = true;
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unable to access EVE JSON path';
      watcherState.reachable = false;
      watcherState.status = 'error';
      watcherState.lastError = `Failed reading Suricata EVE file (${evePath}): ${msg}`;
      return await respond();
    }

    if (!watcherState.initializedOffset) {
      watcherState.bytesOffset = await computeInitialOffset(
        handle,
        size,
        ino,
        resolved,
        initialPosition,
        backfillBytes,
        options?.resumeFromDb ?? true
      );
      watcherState.initializedOffset = true;
    } else if (
      (lastFileIno !== 0 && ino !== 0 && ino !== lastFileIno) ||
      size < watcherState.bytesOffset
    ) {
      watcherState.bytesOffset = 0; // rotated or truncated
    }
    lastFileIno = ino;

    const buffer = Buffer.alloc(Math.min(size - watcherState.bytesOffset, chunkSizeBytes));
    const { bytesRead } = buffer.length
      ? await handle.read(buffer, 0, buffer.length, watcherState.bytesOffset)
      : { bytesRead: 0 };
    const completeLength = buffer.subarray(0, bytesRead).lastIndexOf(0x0a) + 1;

    if (completeLength === 0) {
      if (bytesRead >= chunkSizeBytes) {
        watcherState.bytesOffset += bytesRead;
        watcherState.processingFailures += 1;
        updateHealth(`Skipped an EVE line longer than ${chunkSizeBytes} bytes.`);
      } else {
        updateHealth(null); // nothing new, or a line still being written
      }
      return await respond();
    }

    ingestResult = await ingestSuricataEvePayload(
      { eveJsonLines: buffer.toString('utf8', 0, completeLength) },
      'suricata_eve'
    );
    const failedWrite = Object.values(ingestResult.persistence).find((p) => !p.persisted);
    watcherState.dbPersistence = failedWrite ?? ingestResult.persistence.suricataEvents;
    if (failedWrite) {
      // Keep the position: the same bytes are read again next poll, and inserts are idempotent.
      updateHealth(`${failedWrite.error} New events are kept in the log and will be retried.`);
      return await respond();
    }

    if ((options?.correlate ?? true) && ingestResult.anomalies.length > 0) {
      const result = await correlateAndPersistSuricataAnomalies(ingestResult.anomalies);
      correlatedIncidents = result.incidents;
      correlationPersistence = result.persistence;
      if (
        correlationPersistence &&
        !correlationPersistence.persisted &&
        !isRowDataError(correlationPersistence.errorCode)
      ) {
        updateHealth(`${correlationPersistence.error} Correlation will be retried.`);
        return await respond();
      }
    }

    // Everything is stored, so it is now safe to move past these bytes.
    watcherState.bytesOffset += completeLength;
    watcherState.eventsIngested += ingestResult.parsedCount;
    watcherState.statsEventsCount += ingestResult.statsCount;
    watcherState.ignoredEventsCount += ingestResult.ignoredCount;
    watcherState.processingFailures += ingestResult.failedLines + ingestResult.rejectedRows;
    if (ingestResult.latestStats) watcherState.latestStats = ingestResult.latestStats;
    if (ingestResult.events.length > 0) {
      watcherState.lastIngestAt = new Date().toISOString();
      const newest = ingestResult.events.reduce(
        (max, e) => Math.max(max, Date.parse(e.eventTimestamp)),
        0
      );
      // The column is a 32-bit integer; an old backlog could exceed it.
      watcherState.eventLagMs = Math.min(2_147_483_647, Math.max(0, Date.now() - newest));
    }

    const dataProblem =
      ingestResult.parseErrors[0] ||
      (ingestResult.rejectedRows > 0
        ? `${ingestResult.rejectedRows} record(s) were rejected by the database.`
        : null) ||
      (correlationPersistence?.persisted === false ? correlationPersistence.error || null : null);
    updateHealth(dataProblem);
    return await respond();
  } catch (err: unknown) {
    updateHealth(err instanceof Error ? err.message : 'Collector poll failed.');
    return await respond();
  } finally {
    await handle?.close();
  }
}

/** Collector status. Hosts that do not run the collector report the status it saved in Supabase. */
export async function getSuricataWatcherStatus(): Promise<SuricataWatcherStatus> {
  const { evePath, wslDistro } = resolveConfiguredEvePath();
  if (evePath) {
    return { ...watcherState, configured: true, evePath, wslDistro };
  }

  const row = await readSensorHealthRow().catch(() => null);
  if (!row) return { ...watcherState };
  const details = (row.details || {}) as Partial<SuricataWatcherStatus>;
  const collectorStopped = !(Date.now() - Date.parse(row.updated_at) <= staleAfterMs());
  return {
    ...watcherState,
    ...details,
    status: collectorStopped ? 'offline' : row.status,
    lastHeartbeat: row.last_heartbeat,
    eventsIngested: row.events_ingested,
    processingFailures: row.processing_failures,
    eventLagMs: row.event_lag_ms,
    lastError: collectorStopped
      ? `The collector last reported at ${row.updated_at}.`
      : row.last_error,
  };
}

let pollTimer: NodeJS.Timeout | null = null;

export function startSuricataBackgroundPoller() {
  loadServerEnv();
  const { evePath } = resolveConfiguredEvePath();
  if (!evePath || pollTimer) return;
  const intervalMs = Math.max(2000, Number(process.env.SURICATA_POLL_INTERVAL_MS) || 5000);
  const poll = () => {
    pollConfiguredSuricataEveFile().catch((err) => console.error('[suricata] Poll failed:', err));
  };
  poll();
  pollTimer = setInterval(poll, intervalMs);
  pollTimer.unref?.();
}
