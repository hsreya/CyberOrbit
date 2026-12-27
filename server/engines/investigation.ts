import { formatSupabaseError, getSupabaseClients, missingWriteClientStatus } from '../db/supabaseAdmin.ts';
import type {
  EvidenceItem,
  IncidentActivity,
  Investigation,
  PersistenceStatus,
  RelatedRecord,
} from '../types.ts';
import { INCIDENT_STATUSES, setIncidentStatus, type IncidentStatus } from './incidentStore.ts';
import { TECHNIQUES } from './mitre.ts';

const MIGRATION = 'supabase/migrations/003_incident_investigation.sql';
const MAX_EVIDENCE = 100;
const MAX_ACTIVITY = 500;
const MAX_NOTE = 4000;
const MAX_CITED = 50;
const ID_CHUNK = 40; // keeps request URLs short
const SAME_FLOW_MS = 60 * 60 * 1000; // Suricata can reuse a flow number later

export const OUTCOMES = ['confirmed_attack', 'false_alarm', 'harmless', 'undetermined'];

type Row = Record<string, any>;

/** An expected problem, with the HTTP status that describes it. */
export class InvestigationError extends Error {
  constructor(readonly http: number, message: string, readonly extra: Record<string, unknown> = {}) {
    super(message);
  }
}

/** The table or function from the Phase 5 SQL does not exist yet. */
function isNotInstalled(error: { code?: string } | null | undefined): boolean {
  return ['PGRST205', '42P01', 'PGRST202', '42883'].includes(error?.code || '');
}

export function failure(error: { code?: string; message?: string }, context: string): InvestigationError {
  if (isNotInstalled(error)) {
    return new InvestigationError(503, `Investigation history is not set up yet. Run ${MIGRATION} in the Supabase SQL Editor.`);
  }
  const persistence = formatSupabaseError(error, context);
  return new InvestigationError(503, persistence.error!, { persistence });
}

export function database() {
  const { writeClient } = getSupabaseClients();
  if (!writeClient) throw new InvestigationError(503, missingWriteClientStatus().error!);
  return writeClient;
}

export function text(value: unknown, name: string, max: number, required = true): string {
  const out = typeof value === 'string' ? value.trim() : '';
  if (required && !out) throw new InvestigationError(400, `${name} is required.`);
  if (out.length > max) throw new InvestigationError(400, `${name} is too long (limit ${max} characters).`);
  return out;
}

export async function requireIncident(id: string): Promise<Row> {
  const { data, error } = await database().from('incidents').select('*').eq('id', id).maybeSingle();
  if (error) throw failure(error, 'Failed to load the incident');
  if (!data) throw new InvestigationError(404, `Incident ${id} was not found.`);
  return data;
}

/** Cited alerts must belong to this incident, so a note can never point at unrelated evidence. */
async function requireEvidence(incidentId: string, value: unknown, required: boolean): Promise<string[]> {
  if (value !== undefined && (!Array.isArray(value) || value.some((v) => typeof v !== 'string' || v.length > 200))) {
    throw new InvestigationError(400, 'evidenceIds must be a list of alert IDs.');
  }
  const ids = [...new Set((value as string[] | undefined) ?? [])];
  if (ids.length > MAX_CITED) throw new InvestigationError(400, `Cite at most ${MAX_CITED} alerts.`);
  if (ids.length === 0) {
    if (required) throw new InvestigationError(400, 'Cite at least one alert from this incident as evidence.');
    return [];
  }
  const known = new Set<string>();
  const nodes = ids.flatMap((id) => [`event-${id}`, `alert-${id}`]);
  for (let i = 0; i < nodes.length; i += ID_CHUNK) {
    const { data, error } = await database()
      .from('incident_relationships')
      .select('evidence_refs')
      .eq('incident_id', incidentId)
      .eq('relationship_type', 'INITIATED')
      .in('target_node_id', nodes.slice(i, i + ID_CHUNK));
    if (error) throw failure(error, 'Failed to check the evidence');
    for (const row of data || []) known.add(row.evidence_refs[0]);
  }
  const foreign = ids.find((id) => !known.has(id));
  if (foreign) throw new InvestigationError(400, `Alert ${foreign} is not part of this incident.`);
  return ids;
}

async function record(row: { incident_id: string; kind: string; actor: string; note: string; details: Row }) {
  const { error } = await database().from('incident_activity').insert(row);
  if (error) throw failure(error, 'Failed to save');
}

type Body = Record<string, unknown>;

/** An observation must cite evidence. Anything else is saved as a hypothesis. */
export async function addNote(incidentId: string, body: Body) {
  const actor = text(body.actor, 'Your name', 80);
  const note = text(body.note, 'Note', MAX_NOTE);
  if (body.type !== 'observation' && body.type !== 'hypothesis') {
    throw new InvestigationError(400, 'type must be observation or hypothesis.');
  }
  await requireIncident(incidentId);
  const evidenceIds = await requireEvidence(incidentId, body.evidenceIds, body.type === 'observation');
  await record({ incident_id: incidentId, kind: 'note', actor, note, details: { type: body.type, evidenceIds } });
}

export async function markEvidence(incidentId: string, body: Body) {
  const actor = text(body.actor, 'Your name', 80);
  if (!['supports', 'not_relevant', 'unmarked'].includes(body.mark as string)) {
    throw new InvestigationError(400, 'mark must be supports, not_relevant or unmarked.');
  }
  const note = text(body.note, 'Reason', MAX_NOTE, body.mark === 'not_relevant');
  await requireIncident(incidentId);
  const evidenceIds = await requireEvidence(incidentId, [text(body.eventId, 'eventId', 200)], true);
  await record({ incident_id: incidentId, kind: 'evidence', actor, note, details: { mark: body.mark, evidenceIds } });
}

/** Confirms, adds or rejects a technique. The automatic mapping itself is never overwritten. */
export async function decideTechnique(incidentId: string, body: Body) {
  const actor = text(body.actor, 'Your name', 80);
  if (body.decision !== 'accepted' && body.decision !== 'rejected') {
    throw new InvestigationError(400, 'decision must be accepted or rejected.');
  }
  const note = text(body.note, 'Reason', MAX_NOTE);
  const incident = await requireIncident(incidentId);
  const same = (t: Row) => t.techniqueId === body.techniqueId && (!body.tactic || t.tactic === body.tactic);
  const technique = ((incident.mitre_techniques as Row[] | null) || []).find(same) ?? TECHNIQUES.find(same);
  if (!technique) throw new InvestigationError(400, 'Unknown MITRE technique for this tactic.');
  const evidenceIds = await requireEvidence(incidentId, body.evidenceIds, body.decision === 'accepted');
  const { techniqueId, techniqueName, tactic } = technique;
  await record({
    incident_id: incidentId,
    kind: 'mitre',
    actor,
    note,
    details: { decision: body.decision, techniqueId, techniqueName, tactic, evidenceIds },
  });
}

export async function changeStatus(
  incidentId: string,
  body: Body
): Promise<{ status: string; persistence: PersistenceStatus; audited: boolean; warning?: string }> {
  const status = body.status as IncidentStatus;
  if (!INCIDENT_STATUSES.includes(status)) {
    throw new InvestigationError(400, `Invalid status. Expected one of ${INCIDENT_STATUSES.join(', ')}`);
  }
  if (body.outcome !== undefined && (status !== 'RESOLVED' || !OUTCOMES.includes(body.outcome as string))) {
    throw new InvestigationError(400, `outcome needs status RESOLVED and one of ${OUTCOMES.join(', ')}.`);
  }
  if (body.expected !== undefined && !INCIDENT_STATUSES.includes(body.expected as IncidentStatus)) {
    throw new InvestigationError(400, 'expected must be a valid status.');
  }
  // Older callers send only a status. That still works and is recorded as such.
  const actor = text(body.actor, 'Your name', 80, false) || 'Name not given';
  const note = text(body.note, 'Reason', MAX_NOTE, false);

  const { data, error } = await database().rpc('change_incident_status', {
    p_incident_id: incidentId,
    p_status: status,
    p_expected: body.expected ?? null,
    p_actor: actor,
    p_note: note,
    p_details: body.outcome ? { outcome: body.outcome } : {},
  });
  if (isNotInstalled(error)) {
    const { found, persistence } = await setIncidentStatus(incidentId, status);
    if (!persistence.persisted) throw new InvestigationError(503, persistence.error!, { persistence });
    if (!found) throw new InvestigationError(404, `Incident ${incidentId} was not found.`);
    return { status, persistence, audited: false, warning: `Saved without a history entry. Run ${MIGRATION} in the Supabase SQL Editor.` };
  }
  if (error) throw failure(error, `Failed to update ${incidentId}`);
  if (data?.result === 'not_found') throw new InvestigationError(404, `Incident ${incidentId} was not found.`);
  if (data?.result === 'conflict') {
    throw new InvestigationError(409, `Not saved: someone changed the status to ${data.status} in the meantime.`, { status: data.status });
  }
  return { status, persistence: { persisted: true, target: 'supabase', recordsWritten: 2 }, audited: true };
}

/** History of this incident and of any incident that was merged into it, oldest first. */
async function loadActivity(incidentId: string): Promise<Investigation['history']> {
  const seen = new Set<string>();
  const rows: Row[] = [];
  let todo = [incidentId];
  let truncated = false;
  while (todo.length > 0 && seen.size < 50) {
    todo.forEach((id) => seen.add(id));
    const { data, error } = await database()
      .from('incident_activity')
      .select('*')
      .in('incident_id', todo)
      .order('created_at', { ascending: false })
      .limit(MAX_ACTIVITY);
    if (error) return { available: false, error: failure(error, 'Failed to load the history').message, activity: [], truncated: false };
    truncated ||= (data || []).length === MAX_ACTIVITY;
    rows.push(...(data || []));
    todo = (data || []).map((r) => r.details?.from).filter((id, i) => data![i].kind === 'merged' && id && !seen.has(id));
  }
  rows.sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at));
  const activity = rows.map((r): IncidentActivity => ({
    id: r.id,
    incidentId: r.incident_id,
    kind: r.kind,
    actor: r.actor,
    note: r.note,
    details: r.details || {},
    createdAt: r.created_at,
  }));
  return { available: true, activity, truncated };
}

function describe(row: Row): string {
  const raw = row.raw_eve || {};
  if (row.event_type === 'alert') return row.signature || 'Alert';
  if (row.event_type === 'flow') {
    const f = raw.flow || {};
    return `${f.pkts_toserver ?? '?'} packets out, ${f.pkts_toclient ?? '?'} back; ${f.bytes_toserver ?? '?'} bytes out, ${f.bytes_toclient ?? '?'} back; state ${f.state ?? 'unknown'}`;
  }
  if (row.event_type === 'http') return [raw.http?.http_method, raw.http?.hostname, raw.http?.url, raw.http?.status].filter(Boolean).join(' ');
  if (row.event_type === 'dns') return raw.dns?.rrname || raw.dns?.queries?.[0]?.rrname || 'DNS record';
  if (row.event_type === 'tls') return raw.tls?.sni || raw.tls?.subject || 'TLS session';
  return `${row.event_type} record`;
}

export async function getInvestigation(incidentId: string): Promise<Investigation> {
  const db = database();
  const incident = await requireIncident(incidentId);
  const [members, history] = await Promise.all([
    db
      .from('incident_relationships')
      .select('evidence_refs,source_label,target_label,observed_at')
      .eq('incident_id', incidentId)
      .eq('relationship_type', 'INITIATED')
      .order('observed_at', { ascending: false })
      .limit(MAX_EVIDENCE),
    loadActivity(incidentId),
  ]);
  if (members.error) throw failure(members.error, 'Failed to load the evidence');

  const ids = (members.data || []).map((m) => m.evidence_refs[0] as string);
  const byId = async (table: string) => {
    const found = new Map<string, Row>();
    for (let i = 0; i < ids.length; i += ID_CHUNK) {
      const { data, error } = await db.from(table).select('*').in('id', ids.slice(i, i + ID_CHUNK));
      if (error) throw failure(error, `Failed to load ${table}`);
      for (const row of data || []) found.set(row.id, row);
    }
    return found;
  };
  const [alerts, records] = await Promise.all([byId('anomalies'), byId('suricata_events')]);

  // Other records of the same connection: what the alert was actually part of.
  const flowIds = [...new Set([...records.values()].map((r) => r.flow_id).filter(Boolean))] as string[];
  const sameFlow = new Map<string, Row[]>();
  for (let i = 0; i < flowIds.length; i += ID_CHUNK) {
    const { data, error } = await db
      .from('suricata_events')
      .select('*')
      .in('flow_id', flowIds.slice(i, i + ID_CHUNK))
      .order('event_timestamp', { ascending: false })
      .limit(300);
    if (error) throw failure(error, 'Failed to load related records');
    for (const row of data || []) sameFlow.set(row.flow_id, [...(sameFlow.get(row.flow_id) || []), row]);
  }

  const evidence = (members.data || []).map((m): EvidenceItem => {
    const id = m.evidence_refs[0] as string;
    const alert = alerts.get(id);
    const rec = records.get(id);
    const related = (rec?.flow_id ? sameFlow.get(rec.flow_id) || [] : [])
      .filter((r) => r.id !== id && Math.abs(Date.parse(r.event_timestamp) - Date.parse(rec!.event_timestamp)) <= SAME_FLOW_MS)
      .slice(0, 10)
      .map((r): RelatedRecord => ({ id: r.id, eventType: r.event_type, timestamp: r.event_timestamp, summary: describe(r) }));
    return {
      id,
      title: alert?.event ?? m.target_label,
      observedAt: m.observed_at,
      severity: alert?.severity ?? null,
      sourceIp: alert?.ip ?? m.source_label,
      sourcePort: alert?.src_port ?? null,
      target: rec?.dest_ip ?? alert?.asset ?? 'unknown',
      targetPort: alert?.dest_port ?? null,
      proto: alert?.proto ?? null,
      origin: id.startsWith('beh-') ? 'behavior_model' : id.startsWith('bcn-') ? 'check_in_timing' : alert?.source_type ?? 'unknown',
      signatureId: rec?.signature_id ?? null,
      summary: alert?.payload_snippet ?? '',
      rawRecord: rec?.raw_eve ?? null,
      related,
    };
  });

  return {
    incidentId,
    status: incident.status,
    evidence,
    evidenceTotal: Math.max(Number(incident.event_count || 0), evidence.length),
    history,
    techniques: TECHNIQUES,
  };
}
