import { formatSupabaseError, getSupabaseClients, missingWriteClientStatus } from '../db/supabaseAdmin.ts';
import type { AttackIncident, CorrelatableEvent, PersistenceStatus } from '../types.ts';
import { buildAttackIncidents, CORRELATION_WINDOW_MS, persistAttackIncidents } from './attackChainEngine.ts';
import { mitreFromRuleMetadata } from './mitre.ts';

export type IncidentStatus = AttackIncident['status'];
export const INCIDENT_STATUSES: IncidentStatus[] = ['OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED'];

const PAGE_SIZE = 1000;
const MAX_MEMBER_PAGES = 20;
const MAX_NEARBY_ALERTS = 300;
/** Older members beyond this are counted but not re-analysed. */
const MAX_REBUILT_MEMBERS = 300;
const ID_CHUNK = 40; // keeps request URLs short

export interface CorrelationResult {
  incidents: AttackIncident[];
  persistence: PersistenceStatus;
}

type Row = Record<string, any>;
interface QueryResult {
  data: unknown;
  error: { code?: string; message?: string; hint?: string } | null;
}

class StoreError extends Error {
  constructor(readonly status: PersistenceStatus) {
    super(status.error);
  }
}

function rowsOrThrow(result: QueryResult, context: string): Row[] {
  if (result.error) throw new StoreError(formatSupabaseError(result.error, context));
  return (result.data as Row[] | null) || [];
}

function chunk<T>(items: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
}

export function anomalyRowToEvent(row: Row): CorrelatableEvent {
  return {
    id: row.id,
    severity: row.severity,
    event: row.event,
    ip: row.ip,
    asset: row.asset,
    timestamp: row.timestamp,
    observedAtIso: row.observed_at || row.created_at || new Date().toISOString(),
    status: row.status,
    confidence: row.confidence !== null && row.confidence !== undefined ? Number(row.confidence) : null,
    payloadSnippet: row.payload_snippet || '',
    geoOrigin: row.geo_origin || 'Unknown',
    cveId: row.cve_id || undefined,
    attackVector: row.attack_vector || undefined,
    sourceType: row.source_type || 'manual',
    srcPort: row.src_port || undefined,
    destPort: row.dest_port || undefined,
    proto: row.proto || undefined,
  };
}

let queue: Promise<unknown> = Promise.resolve();

/**
 * Adds events to stored incidents, or opens new ones. Runs one at a time so the collector and
 * a dashboard request cannot both open an incident for the same attack.
 *
 * - A growing attack keeps its incident ID.
 * - Two incidents joined by new evidence are merged into one.
 * - A RESOLVED incident is closed: later activity opens a new incident instead of being hidden in it.
 */
export function correlateIntoIncidents(newEvents: CorrelatableEvent[]): Promise<CorrelationResult> {
  const run = queue.then(() => correlate(newEvents));
  queue = run.catch(() => undefined);
  return run;
}

async function correlate(newEvents: CorrelatableEvent[]): Promise<CorrelationResult> {
  if (newEvents.length === 0) {
    return { incidents: [], persistence: { persisted: true, target: 'supabase', recordsWritten: 0 } };
  }
  const { writeClient: db } = getSupabaseClients();
  if (!db) {
    return { incidents: buildAttackIncidents(newEvents), persistence: missingWriteClientStatus() };
  }

  try {
    // 1. Alerts close enough in time to be related to the new ones.
    const pool = new Map<string, CorrelatableEvent>();
    const times = newEvents.map((e) => Date.parse(e.observedAtIso)).filter((t) => !Number.isNaN(t));
    if (times.length > 0) {
      const from = times.reduce((a, b) => Math.min(a, b)) - CORRELATION_WINDOW_MS;
      const to = times.reduce((a, b) => Math.max(a, b)) + CORRELATION_WINDOW_MS;
      const nearby = await db
        .from('anomalies')
        .select('*')
        .gte('observed_at', new Date(from).toISOString())
        .lte('observed_at', new Date(to).toISOString())
        .order('observed_at', { ascending: false })
        .limit(MAX_NEARBY_ALERTS);
      for (const row of rowsOrThrow(nearby, 'Failed to load nearby alerts')) {
        pool.set(row.id, anomalyRowToEvent(row));
      }
    }
    for (const ev of newEvents) pool.set(ev.id, ev);

    // 2. Which stored incidents already hold these alerts?
    const incidentOf = new Map<string, string>();
    const nodeIds = [...pool.keys()].flatMap((id) => [`event-${id}`, `alert-${id}`]);
    for (const ids of chunk(nodeIds, ID_CHUNK)) {
      const found = await db
        .from('incident_relationships')
        .select('incident_id,evidence_refs')
        .eq('relationship_type', 'INITIATED')
        .in('target_node_id', ids);
      for (const row of rowsOrThrow(found, 'Failed to load incident membership')) {
        incidentOf.set(row.evidence_refs[0], row.incident_id);
      }
    }

    const stored = new Map<string, Row>();
    for (const ids of chunk([...new Set(incidentOf.values())], ID_CHUNK)) {
      const found = await db.from('incidents').select('*').in('id', ids);
      for (const row of rowsOrThrow(found, 'Failed to load incidents')) stored.set(row.id, row);
    }
    for (const [eventId, incidentId] of incidentOf) {
      if (stored.get(incidentId)?.status === 'RESOLVED') {
        pool.delete(eventId);
        incidentOf.delete(eventId);
      }
    }

    // 3. Bring in the rest of each open incident, however long ago it started.
    const members = new Map<string, string[]>();
    for (const incidentId of new Set(incidentOf.values())) {
      const ids: string[] = [];
      for (let page = 0; page < MAX_MEMBER_PAGES; page += 1) {
        const found = await db
          .from('incident_relationships')
          .select('evidence_refs')
          .eq('incident_id', incidentId)
          .eq('relationship_type', 'INITIATED')
          .order('observed_at', { ascending: false })
          .range(page * PAGE_SIZE, (page + 1) * PAGE_SIZE - 1);
        const rows = rowsOrThrow(found, 'Failed to load incident members');
        for (const row of rows) ids.push(row.evidence_refs[0]);
        if (rows.length < PAGE_SIZE) break;
      }
      members.set(incidentId, ids);
      for (const id of ids) incidentOf.set(id, incidentId);
      const missing = ids.filter((id) => !pool.has(id)).slice(0, MAX_REBUILT_MEMBERS);
      for (const part of chunk(missing, ID_CHUNK)) {
        const found = await db.from('anomalies').select('*').in('id', part);
        for (const row of rowsOrThrow(found, 'Failed to load incident alerts')) {
          pool.set(row.id, anomalyRowToEvent(row));
        }
      }
    }

    // 4. Restore details that the alerts table does not hold.
    const incomplete = [...pool.values()].filter(
      (e) => e.sourceType !== 'manual' && (!e.flowId || !e.ruleMitre)
    );
    for (const part of chunk(incomplete, ID_CHUNK)) {
      const found = await db
        .from('suricata_events')
        .select('id,flow_id,dest_ip,raw_eve')
        .in('id', part.map((e) => e.id));
      for (const row of rowsOrThrow(found, 'Failed to load Suricata records')) {
        const ev = pool.get(row.id)!;
        pool.set(row.id, {
          ...ev,
          flowId: ev.flowId ?? row.flow_id ?? undefined,
          destIp: ev.destIp ?? row.dest_ip ?? undefined,
          ruleMitre: ev.ruleMitre ?? mitreFromRuleMetadata(row.raw_eve),
        });
      }
    }

    // 5. Rebuild, keeping known members together and reusing the stored ID.
    const absorbed = new Map<string, string[]>();
    const statusRank = (s: string) => ['INVESTIGATING', 'CONTAINED', 'OPEN'].indexOf(s);
    const incidents = buildAttackIncidents([...pool.values()], {
      incidentOf,
      chooseId: (existing) => {
        // Prefer the incident an analyst is working on, then the oldest.
        const [keep, ...rest] = [...existing].sort((a, b) => {
          const x = stored.get(a)!;
          const y = stored.get(b)!;
          return (
            statusRank(x.status) - statusRank(y.status) ||
            Date.parse(x.first_seen) - Date.parse(y.first_seen)
          );
        });
        absorbed.set(keep, rest);
        return keep;
      },
    });
    const newIds = new Set(newEvents.map((e) => e.id));
    const touched = incidents.filter((inc) => inc.timeline.some((t) => newIds.has(t.eventId)));

    for (const inc of touched) {
      const sources = [inc.id, ...(absorbed.get(inc.id) || [])].filter((id) => stored.has(id));
      inc.status = (stored.get(inc.id)?.status as IncidentStatus) ?? 'OPEN';

      const allIds = new Set(inc.timeline.map((t) => t.eventId));
      const rebuilt = allIds.size;
      for (const id of sources) for (const m of members.get(id) || []) allIds.add(m);
      if (allIds.size === rebuilt) continue;
      // Not every member was re-analysed, so keep what the stored rows already know.
      const rows = sources.map((id) => stored.get(id)!);
      const union = (own: string[], column: string) => [
        ...new Set([...own, ...rows.flatMap((r) => (r[column] as string[]) || [])]),
      ];
      inc.eventCount = allIds.size;
      inc.sourceIps = union(inc.sourceIps, 'source_ips');
      inc.affectedAssets = union(inc.affectedAssets, 'affected_assets');
      inc.firstSeen = new Date(
        Math.min(Date.parse(inc.firstSeen), ...rows.map((r) => Date.parse(r.first_seen)))
      ).toISOString();
    }

    const persistence = await persistAttackIncidents(touched);
    if (!persistence.persisted) return { incidents: touched, persistence };

    // 6. The merged incident now owns the evidence. Close the others with a pointer to it.
    for (const inc of touched) {
      for (const id of absorbed.get(inc.id) || []) {
        // Recorded first, so notes on the closed incident stay reachable from the one that remains.
        const { error: logError } = await db.from('incident_activity').insert([
          { incident_id: inc.id, kind: 'merged', actor: 'CyberOrbit', details: { from: id } },
          { incident_id: id, kind: 'merged', actor: 'CyberOrbit', details: { into: inc.id } },
        ]);
        // The history table is optional until its migration has been run.
        if (logError && !['PGRST205', '42P01'].includes(logError.code)) {
          throw new StoreError(formatSupabaseError(logError, `Failed to record the merge of ${id}`));
        }
        const moved = await db
          .from('incident_relationships')
          .update({ incident_id: inc.id })
          .eq('incident_id', id)
          .neq('relationship_type', 'CORRELATED_TO_INCIDENT');
        rowsOrThrow(moved, `Failed to move evidence from ${id}`);
        const { error } = await db
          .from('incidents')
          .update({
            status: 'RESOLVED',
            summary: `Merged into ${inc.id}. ${stored.get(id)!.summary}`,
            updated_at: new Date().toISOString(),
          })
          .eq('id', id);
        if (error) throw new StoreError(formatSupabaseError(error, `Failed to close merged incident ${id}`));
      }
    }
    return { incidents: touched, persistence };
  } catch (err) {
    if (err instanceof StoreError) return { incidents: [], persistence: err.status };
    throw err;
  }
}

/** Records an analyst's decision. Correlation never changes the status of an existing incident. */
export async function setIncidentStatus(
  id: string,
  status: IncidentStatus
): Promise<{ found: boolean; persistence: PersistenceStatus }> {
  const { writeClient } = getSupabaseClients();
  if (!writeClient) return { found: false, persistence: missingWriteClientStatus() };
  const { data, error } = await writeClient
    .from('incidents')
    .update({ status, updated_at: new Date().toISOString() })
    .eq('id', id)
    .select('id');
  if (error) return { found: false, persistence: formatSupabaseError(error, `Failed to update ${id}`) };
  return {
    found: (data || []).length > 0,
    persistence: { persisted: true, target: 'supabase', recordsWritten: (data || []).length },
  };
}
