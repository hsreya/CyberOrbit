import net from 'node:net';
import type {
  EvidenceItem,
  IncidentActivity,
  Investigation,
  ResponseAction,
  ResponseImpact,
  ResponsePlan,
  ResponseSuggestion,
} from '../types.ts';
import { database, failure, getInvestigation, InvestigationError, requireIncident, text } from './investigation.ts';
import { isPrivateIp, isPublicIp } from './mitre.ts';

/**
 * Guided response. Suggests actions from the evidence of one incident and records what an analyst decided.
 * Every network action is SIMULATED: this file has no code that changes a firewall, a computer or the network.
 */
const MIGRATION = 'supabase/migrations/004_response_actions.sql';
const LOOK_BACK_MS = 7 * 24 * 60 * 60 * 1000;
const SAMPLE = 1000;
const MAX_TARGETS = 10;
export const DURATIONS_MIN = [60, 24 * 60, 7 * 24 * 60];

type Row = Record<string, any>;
type Draft = Pick<ResponseSuggestion, 'action' | 'target' | 'title' | 'why' | 'evidenceIds'>;

/** Addresses that must never be blocked or cut off, such as a router or a key server. */
function protectedAddresses(): string[] {
  return (process.env.RESPONSE_PROTECTED_IPS || '').split(',').map((s) => s.trim()).filter(Boolean);
}

/** Steps only a person can do. Each is tied to a technique that is backed by the evidence. */
const MANUAL_STEPS: Array<{ techniques: string[]; id: string; title: string; why: string }> = [
  {
    techniques: ['T1110', 'T1078'],
    id: 'check_logins',
    title: 'Check recent logins and change weak passwords',
    why: 'Someone may have guessed or used a password.',
  },
  {
    techniques: ['T1190', 'T1210', 'T1505'],
    id: 'update_software',
    title: 'Update the attacked software and look for changed files',
    why: 'An attack on a known weakness only works on software that was not updated.',
  },
  {
    techniques: ['T1071', 'T1571', 'T1573', 'T1095', 'T1105', 'T1568', 'T1219'],
    id: 'scan_malware',
    title: 'Scan the computer for malware',
    why: 'It may be taking orders from outside. Blocking one address does not remove the malware.',
  },
  {
    techniques: ['T1498', 'T1499'],
    id: 'ask_provider',
    title: 'Ask your internet or hosting provider to filter the flood',
    why: 'A block on your own server does not help when the connection itself is full.',
  },
  {
    techniques: ['T1595', 'T1046', 'T1018'],
    id: 'close_services',
    title: 'Close services that do not need to be reachable',
    why: 'A scan looks for open services to attack next.',
  },
];

/** Techniques that still stand: automatic or accepted, and not rejected by an analyst. */
function standingTechniques(incident: Row, activity: IncidentActivity[]): Set<string> {
  const standing = new Map<string, string>();
  for (const t of (incident.mitre_techniques as Row[] | null) || []) standing.set(`${t.techniqueId}|${t.tactic}`, t.techniqueId);
  for (const a of activity) {
    if (a.kind !== 'mitre') continue;
    const key = `${a.details.techniqueId}|${a.details.tactic}`;
    if (a.details.decision === 'accepted') standing.set(key, a.details.techniqueId!);
    else standing.delete(key);
  }
  return new Set(standing.values());
}

function draftSuggestions(evidence: EvidenceItem[], techniques: Set<string>): Draft[] {
  const drafts = new Map<string, Draft>();
  const add = (action: ResponseAction, target: string, title: string, why: string, evidenceId: string) => {
    const key = `${action}|${target}`;
    const draft = drafts.get(key) ?? { action, target, title, why, evidenceIds: [] };
    if (!draft.evidenceIds.includes(evidenceId)) draft.evidenceIds.push(evidenceId);
    drafts.set(key, draft);
  };
  for (const e of evidence) {
    for (const ip of [e.sourceIp, e.target]) {
      if (isPublicIp(ip)) {
        add('block_address', ip, `Block ${ip}`, 'This outside address appears in the alerts. Blocking stops further contact with it.', e.id);
      }
    }
    if (net.isIP(e.sourceIp) && isPrivateIp(e.sourceIp)) {
      add('isolate_computer', e.sourceIp, `Isolate ${e.sourceIp}`, 'The alerts name this computer of yours as the source, so it may be infected or misused.', e.id);
    }
  }
  // Most evidence first, so a long list keeps the strongest suggestions.
  const network = [...drafts.values()].sort((a, b) => b.evidenceIds.length - a.evidenceIds.length).slice(0, MAX_TARGETS);
  const manual = MANUAL_STEPS.filter((s) => s.techniques.some((t) => techniques.has(t))).map((s): Draft => ({
    action: 'manual_step',
    target: s.id,
    title: s.title,
    why: `${s.why} Suggested because of ${s.techniques.filter((t) => techniques.has(t)).join(', ')}.`,
    evidenceIds: [],
  }));
  return [...network, ...manual];
}

/** Connections of an address in the stored records: what the action would have stopped. */
async function measure(target: string, from: string, to: string): Promise<ResponseImpact> {
  const side = (mine: string, other: string) =>
    database()
      .from('network_flows')
      .select(`${other},recorded_at`, { count: 'exact' })
      .eq(mine, target)
      .neq('source_type', 'simulated')
      .gte('recorded_at', from)
      .lte('recorded_at', to)
      .order('recorded_at', { ascending: false })
      .limit(SAMPLE);
  const [out, back] = await Promise.all([side('source_ip', 'dest_ip'), side('dest_ip', 'source_ip')]);
  if (out.error || back.error) throw failure((out.error || back.error)!, 'Failed to measure the effect');
  const peers = new Map<string, number>();
  for (const r of (out.data || []) as Row[]) peers.set(r.dest_ip, (peers.get(r.dest_ip) ?? 0) + 1);
  for (const r of (back.data || []) as Row[]) peers.set(r.source_ip, (peers.get(r.source_ip) ?? 0) + 1);
  const sampled = (out.data || []).length + (back.data || []).length;
  const connections = Math.max(out.count ?? 0, (out.data || []).length) + Math.max(back.count ?? 0, (back.data || []).length);
  return {
    from,
    to,
    connections,
    peers: [...peers].map(([address, count]) => ({ address, connections: count })).sort((a, b) => b.connections - a.connections).slice(0, 10),
    peerCount: peers.size,
    partial: sampled < connections,
  };
}

/** Website names seen at an address. One address can serve many sites. */
async function namesAt(ip: string): Promise<string[]> {
  const { data, error } = await database()
    .from('suricata_events')
    .select('event_type,raw_eve')
    .eq('dest_ip', ip)
    .in('event_type', ['http', 'tls'])
    .order('event_timestamp', { ascending: false })
    .limit(200);
  if (error) throw failure(error, 'Failed to load website names');
  const names = (data || []).map((r: Row) => r.raw_eve?.http?.hostname || r.raw_eve?.tls?.sni).filter((n) => typeof n === 'string' && n && !net.isIP(n));
  return [...new Set(names)].slice(0, 5);
}

async function flaggedBy(ip: string): Promise<{ checked: number; flagged: string[] }> {
  const { data, error } = await database().from('threat_intel_cache').select('provider,verdict').eq('indicator', ip);
  if (error) return { checked: 0, flagged: [] }; // reputation is extra information, never a requirement
  return {
    checked: (data || []).length,
    flagged: (data || []).filter((r: Row) => r.verdict === 'malicious' || r.verdict === 'suspicious').map((r: Row) => r.provider),
  };
}

async function warningsFor(draft: Draft, impact: ResponseImpact): Promise<string[]> {
  const out: string[] = [];
  if (draft.action === 'isolate_computer') {
    out.push('The computer would lose every connection, including remote help. Its user should be told first.');
    if (impact.peerCount > 5) out.push(`It talked to ${impact.peerCount} addresses in this period. If it is a server, others depend on it.`);
    return out;
  }
  const [names, reputation] = await Promise.all([namesAt(draft.target), flaggedBy(draft.target)]);
  if (names.length > 0) out.push(`Websites seen at this address: ${names.join(', ')}. They would stop working too.`);
  if (impact.peers.filter((p) => isPrivateIp(p.address)).length > 1) out.push('Several of your computers use this address, so check that it is not a normal service.');
  if (reputation.checked === 0) out.push('Its reputation has not been looked up yet. You can check it in the Alerts Console.');
  else if (reputation.flagged.length === 0) out.push('No reputation service flagged it. That does not prove it is safe.');
  else out.push(`Flagged by ${reputation.flagged.join(', ')}.`);
  return out;
}

/** Shown so an analyst can see what a real action would be. Never executed. Targets are checked IP addresses. */
function commandsFor(action: ResponseAction, target: string): ResponseSuggestion['commands'] {
  if (action === 'block_address') {
    const name = `CyberOrbit block ${target}`;
    return {
      where: 'For Windows computers: PowerShell as administrator, on each computer to protect',
      run: ['Inbound', 'Outbound'].map((d) => `New-NetFirewallRule -DisplayName "${name}" -Direction ${d} -RemoteAddress ${target} -Action Block`).join('\n'),
      undo: `Remove-NetFirewallRule -DisplayName "${name}"`,
    };
  }
  return {
    where: `If ${target} runs Windows: PowerShell as administrator, on that computer itself`,
    run: 'Disable-NetAdapter -Name "*"',
    undo: 'Enable-NetAdapter -Name "*"',
  };
}

function refusal(action: ResponseAction, target: string): string | undefined {
  if (action !== 'manual_step' && protectedAddresses().includes(target)) {
    return 'This address is on your protected list (RESPONSE_PROTECTED_IPS), so it cannot be approved.';
  }
  return undefined;
}

function stateOf(last: IncidentActivity | undefined, now: number): ResponseSuggestion['state'] {
  switch (last?.details.decision) {
    case 'approved':
      return Date.parse(last.details.until!) > now ? 'active' : 'expired';
    case 'ended':
    case 'declined':
    case 'done':
      return last.details.decision;
    default:
      return 'suggested';
  }
}

function lastDecisions(activity: IncidentActivity[]): Map<string, IncidentActivity> {
  const last = new Map<string, IncidentActivity>();
  for (const a of activity) if (a.kind === 'response') last.set(`${a.details.action}|${a.details.target}`, a);
  return last;
}

/** The outcome counts only while the incident is still resolved. */
function closedAs(investigation: Investigation): string | null {
  if (investigation.status !== 'RESOLVED') return null;
  const last = [...investigation.history.activity].reverse().find((a) => a.kind === 'status');
  return last?.details.outcome ?? null;
}

async function draftFor(incidentId: string) {
  const [investigation, incident] = await Promise.all([getInvestigation(incidentId), requireIncident(incidentId)]);
  // Without the history we cannot know what was already decided.
  if (!investigation.history.available) throw new InvestigationError(503, investigation.history.error!);
  const { activity } = investigation.history;
  const marks = new Map<string, string>();
  for (const a of activity) if (a.kind === 'evidence') marks.set(a.details.evidenceIds?.[0] ?? '', a.details.mark ?? '');
  const evidence = investigation.evidence.filter((e) => marks.get(e.id) !== 'not_relevant');
  const outcome = closedAs(investigation);
  const harmless = outcome === 'false_alarm' || outcome === 'harmless';
  const drafts = harmless || evidence.length === 0 ? [] : draftSuggestions(evidence, standingTechniques(incident, activity));
  const last = lastDecisions(activity);
  // An approved action stays visible until it ends, even when its evidence was dismissed later.
  for (const [key, a] of last) {
    if (stateOf(a, Date.now()) !== 'active' || drafts.some((d) => `${d.action}|${d.target}` === key)) continue;
    const action = a.details.action as ResponseAction;
    const title = `${action === 'block_address' ? 'Block' : 'Isolate'} ${a.details.target}`;
    drafts.push({ action, target: a.details.target!, title, why: 'The current evidence no longer supports this. Consider ending it.', evidenceIds: [] });
  }
  return { drafts, last, harmless };
}

export async function getResponsePlan(incidentId: string): Promise<ResponsePlan> {
  const { drafts, last, harmless } = await draftFor(incidentId);
  const now = Date.now();
  const suggestions = await Promise.all(
    drafts.map(async (draft): Promise<ResponseSuggestion> => {
      const key = `${draft.action}|${draft.target}`;
      const decided = last.get(key);
      const state = stateOf(decided, now);
      const base = {
        ...draft,
        key,
        state,
        refused: refusal(draft.action, draft.target),
        decision: decided
          ? { actor: decided.actor, at: decided.createdAt, note: decided.note, until: decided.details.until ?? null }
          : null,
      };
      if (draft.action === 'manual_step') return { ...base, simulated: false, impact: null, soFar: null, warnings: [], commands: null };
      const impact = await measure(draft.target, new Date(now - LOOK_BACK_MS).toISOString(), new Date(now).toISOString());
      return {
        ...base,
        simulated: true,
        impact,
        soFar: state === 'active' ? await measure(draft.target, decided!.createdAt, new Date(now).toISOString()) : null,
        warnings: await warningsFor(draft, impact),
        commands: commandsFor(draft.action, draft.target),
      };
    })
  );
  const reason = harmless
    ? 'This incident was closed as a false alarm or harmless, so no action is suggested.'
    : suggestions.length === 0
    ? 'The evidence supports no action.'
    : null;
  return { incidentId, suggestions, reason, durationsMinutes: DURATIONS_MIN };
}

/** Saves a decision. Only something this incident currently suggests can be decided, never a free-text target. */
export async function decideResponse(incidentId: string, body: Record<string, unknown>) {
  const actor = text(body.actor, 'Your name', 80);
  const note = text(body.note, 'Reason', 4000);
  const decision = body.decision as string;
  const { drafts, last } = await draftFor(incidentId);
  const draft = drafts.find((d) => `${d.action}|${d.target}` === body.key);
  if (!draft) throw new InvestigationError(409, 'Not saved: this action is no longer suggested for the incident.');

  const manual = draft.action === 'manual_step';
  const state = stateOf(last.get(body.key as string), Date.now());
  const allowed = manual ? ['done', 'declined'] : state === 'active' ? ['ended'] : ['approved', 'declined'];
  if (!['approved', 'declined', 'ended', 'done'].includes(decision)) {
    throw new InvestigationError(400, 'decision must be approved, declined, ended or done.');
  }
  if (!allowed.includes(decision) || state === decision) {
    throw new InvestigationError(409, `Not saved: this action is currently "${state}". Someone may have decided it in the meantime.`);
  }
  const details: Row = { action: draft.action, target: draft.target, title: draft.title, decision, simulated: !manual, evidenceIds: draft.evidenceIds.slice(0, 50) };
  if (decision === 'approved') {
    const refused = refusal(draft.action, draft.target);
    if (refused) throw new InvestigationError(403, refused);
    if (!DURATIONS_MIN.includes(body.minutes as number)) {
      throw new InvestigationError(400, `minutes must be one of ${DURATIONS_MIN.join(', ')}.`);
    }
    details.minutes = body.minutes;
    details.until = new Date(Date.now() + (body.minutes as number) * 60_000).toISOString();
  }
  const { error } = await database().from('incident_activity').insert({ incident_id: incidentId, kind: 'response', actor, note, details });
  if (error?.code === '23514') {
    throw new InvestigationError(503, `Response actions are not set up yet. Run ${MIGRATION} in the Supabase SQL Editor.`);
  }
  if (error) throw failure(error, 'Failed to save the decision');
}
