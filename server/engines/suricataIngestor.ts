import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  formatSupabaseError,
  getSupabaseClients,
  loadServerEnv,
  missingWriteClientStatus,
} from '../db/supabaseAdmin.ts';
import type {
  CorrelatableEvent,
  NormalizedSuricataEvent,
  PersistenceStatus,
  SeverityLevel,
} from '../types.ts';

export interface SuricataWatcherStatus {
  sensorName: string;
  configured: boolean;
  evePath: string | null;
  wslDistro: string | null;
  reachable: boolean;
  status: 'healthy' | 'degraded' | 'offline' | 'unconfigured' | 'error';
  lastHeartbeat: string | null;
  lastIngestAt: string | null;
  bytesOffset: number;
  eventsIngested: number;
  processingFailures: number;
  eventLagMs: number | null;
  lastError: string | null;
  dbPersistence: PersistenceStatus | null;
}

export interface SuricataIngestResult {
  parsedCount: number;
  failedLines: number;
  alertsGenerated: number;
  flowsGenerated: number;
  events: NormalizedSuricataEvent[];
  anomalies: CorrelatableEvent[];
  persistence: {
    suricataEvents: PersistenceStatus;
    anomalies: PersistenceStatus;
    networkFlows: PersistenceStatus;
  };
  parseErrors: string[];
}

const watcherState: SuricataWatcherStatus = {
  sensorName: 'suricata-eve-wsl2',
  configured: false,
  evePath: null,
  wslDistro: null,
  reachable: false,
  status: 'unconfigured',
  lastHeartbeat: null,
  lastIngestAt: null,
  bytesOffset: 0,
  eventsIngested: 0,
  processingFailures: 0,
  eventLagMs: null,
  lastError: null,
  dbPersistence: null,
};

let lastFileInodeOrSize = 0;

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
  // Map common RFC1918 / lab subnet destinations cleanly or keep explicit IP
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
): { events: NormalizedSuricataEvent[]; parseErrors: string[] } {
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
  for (let i = 0; i < rawObjects.length; i += 1) {
    const item = rawObjects[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      parseErrors.push(`Record ${i + 1}: Expected EVE JSON object.`);
      continue;
    }
    const ev = normalizeSuricataEveRecord(item as Record<string, unknown>, originType);
    if (!ev) {
      parseErrors.push(
        `Record ${i + 1}: Missing required Suricata EVE fields (event_type, src_ip, dest_ip).`
      );
      continue;
    }
    normalized.push(ev);
  }

  return { events: normalized, parseErrors };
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

export async function ingestSuricataEvePayload(
  input: { eveJsonLines?: string; events?: unknown[] },
  originType: 'suricata_eve' | 'simulated' = 'suricata_eve'
): Promise<SuricataIngestResult> {
  const { events, parseErrors } = parseSuricataEveInput(input, originType);
  watcherState.lastHeartbeat = new Date().toISOString();
  watcherState.processingFailures += parseErrors.length;
  if (parseErrors.length > 0) {
    watcherState.lastError = parseErrors[0];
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

    watcherState.dbPersistence = suricataPersistence.persisted
      ? suricataPersistence
      : anomalyPersistence.persisted
      ? suricataPersistence
      : suricataPersistence;

    await persistSensorHealthSnapshot().catch(() => undefined);
  }

  return {
    parsedCount: events.length,
    failedLines: parseErrors.length,
    alertsGenerated: anomalies.length,
    flowsGenerated: flowEvents.length,
    events,
    anomalies,
    persistence: {
      suricataEvents: suricataPersistence,
      anomalies: anomalyPersistence,
      networkFlows: flowPersistence,
    },
    parseErrors,
  };
}

export async function pollConfiguredSuricataEveFile(): Promise<{
  status: SuricataWatcherStatus;
  ingestResult: SuricataIngestResult | null;
}> {
  const { evePath, wslDistro } = resolveConfiguredEvePath();
  watcherState.evePath = evePath;
  watcherState.wslDistro = wslDistro;
  watcherState.configured = Boolean(evePath);
  watcherState.lastHeartbeat = new Date().toISOString();

  if (!evePath) {
    watcherState.reachable = false;
    watcherState.status = 'unconfigured';
    watcherState.lastError =
      'SURICATA_EVE_PATH (or SURICATA_WSL_DISTRO) is not configured. HTTP ingestion at POST /api/suricata/eve remains available.';
    await persistSensorHealthSnapshot().catch(() => undefined);
    return { status: { ...watcherState }, ingestResult: null };
  }

  try {
    const resolved = evePath.startsWith('\\\\') ? evePath : path.resolve(evePath);
    const stat = await fs.stat(resolved);
    watcherState.reachable = true;

    if (stat.size < lastFileInodeOrSize) {
      // Log rotation occurred
      watcherState.bytesOffset = 0;
    }
    lastFileInodeOrSize = stat.size;

    if (stat.size <= watcherState.bytesOffset) {
      watcherState.status = 'healthy';
      watcherState.lastError = null;
      await persistSensorHealthSnapshot().catch(() => undefined);
      return { status: { ...watcherState }, ingestResult: null };
    }

    const handle = await fs.open(resolved, 'r');
    try {
      const bytesToRead = Math.min(stat.size - watcherState.bytesOffset, 2 * 1024 * 1024);
      const buffer = Buffer.alloc(bytesToRead);
      const { bytesRead } = await handle.read(buffer, 0, bytesToRead, watcherState.bytesOffset);
      const chunk = buffer.subarray(0, bytesRead).toString('utf8');
      const lastNewline = chunk.lastIndexOf('\n');
      const completeText = lastNewline >= 0 ? chunk.slice(0, lastNewline + 1) : '';
      const consumedBytes =
        lastNewline >= 0 ? Buffer.byteLength(completeText, 'utf8') : 0;

      watcherState.bytesOffset += consumedBytes;

      if (!completeText.trim()) {
        watcherState.status = 'healthy';
        return { status: { ...watcherState }, ingestResult: null };
      }

      const ingestResult = await ingestSuricataEvePayload(
        { eveJsonLines: completeText },
        'suricata_eve'
      );
      watcherState.status =
        ingestResult.failedLines > 0 || !ingestResult.persistence.suricataEvents.persisted
          ? 'degraded'
          : 'healthy';
      return { status: { ...watcherState }, ingestResult };
    } finally {
      await handle.close();
    }
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : 'Unable to access EVE JSON path';
    watcherState.reachable = false;
    watcherState.status = 'error';
    watcherState.lastError = `Failed reading Suricata EVE file (${evePath}): ${msg}`;
    await persistSensorHealthSnapshot().catch(() => undefined);
    return { status: { ...watcherState }, ingestResult: null };
  }
}

export async function getSuricataWatcherStatus(): Promise<SuricataWatcherStatus> {
  const { evePath, wslDistro } = resolveConfiguredEvePath();
  watcherState.evePath = evePath;
  watcherState.wslDistro = wslDistro;
  watcherState.configured = Boolean(evePath);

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
