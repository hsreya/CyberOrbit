import crypto from 'node:crypto';
import {
  formatSupabaseError,
  getSupabaseClients,
  missingWriteClientStatus,
} from '../db/supabaseAdmin.ts';
import { mapEventToMitre, tacticStage } from './mitre.ts';
import type {
  AttackGraphNodeData,
  AttackIncident,
  AttackRelationshipEdge,
  AttackTimelineEntry,
  CorrelatableEvent,
  MitreTechniqueHit,
  PersistenceStatus,
  SeverityLevel,
} from '../types.ts';

const ASSET_METADATA: Record<string, { tier: string; criticality: number; subnet: string }> = {
  'gateway-01': { tier: 'edge', criticality: 4, subnet: '10.0.1.0/24' },
  'edge-api-01': { tier: 'edge', criticality: 4, subnet: '10.0.1.0/24' },
  'edge-api-02': { tier: 'edge', criticality: 4, subnet: '10.0.1.0/24' },
  'dns-resolver-04': { tier: 'infra', criticality: 3, subnet: '10.0.1.0/24' },
  'auth-service': { tier: 'identity', criticality: 5, subnet: '10.0.2.0/24' },
  'admin-portal': { tier: 'identity', criticality: 5, subnet: '10.0.2.0/24' },
  'partner-gateway': { tier: 'edge', criticality: 3, subnet: '10.0.1.0/24' },
  'db-cluster-prod': { tier: 'data', criticality: 5, subnet: '10.0.3.0/24' },
};

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

function parseTimestampMs(ev: CorrelatableEvent): number {
  const isoParsed = Date.parse(ev.observedAtIso);
  if (!Number.isNaN(isoParsed)) {
    return isoParsed;
  }
  // Fallback for HH:MM:SS display timestamps on current day
  const match = ev.timestamp.match(/^(\d{2}):(\d{2})(?::(\d{2}))?$/);
  if (match) {
    const now = new Date();
    now.setHours(Number(match[1]), Number(match[2]), Number(match[3] || 0), 0);
    return now.getTime();
  }
  return Date.now();
}

interface PairLinkScore {
  weight: number; // 0..1
  signals: string[];
  relationshipType: string;
  stageKind: 'observed' | 'inferred';
}

export const CORRELATION_WINDOW_MS = 30 * 60 * 1000; // 30 minutes
const MIN_LINK_WEIGHT = 0.45;
const MIN_SIGNAL_COUNT = 2;

/**
 * Evaluates whether two events belong in the same causal chain.
 * They must share a flow, a source, a pivot host, or the same alert on the same target.
 * Closeness in time alone, or two different sources hitting one server, is not enough.
 */
export function scoreEventPair(a: CorrelatableEvent, b: CorrelatableEvent): PairLinkScore {
  const tA = parseTimestampMs(a);
  const tB = parseTimestampMs(b);
  const deltaMs = Math.abs(tB - tA);
  const sameFlow = Boolean(a.flowId && b.flowId && a.flowId === b.flowId);

  const [first, second] = tA <= tB ? [a, b] : [b, a];
  const sameSource = a.ip === b.ip;
  const pivot = !sameSource && first.asset === second.ip;
  const sameAttackOnTarget = a.asset === b.asset && a.event === b.event;
  const connected = sameFlow || sameSource || pivot || sameAttackOnTarget;
  // A simulation must never become part of a real incident.
  const mixesSimulation = (a.sourceType === 'simulated') !== (b.sourceType === 'simulated');

  if (mixesSimulation || !connected || (deltaMs > CORRELATION_WINDOW_MS && !sameFlow)) {
    return {
      weight: 0,
      signals: [],
      relationshipType: 'UNRELATED',
      stageKind: 'observed',
    };
  }

  const signals: string[] = [];
  let weight = 0;

  // 1. Temporal proximity (max 0.25)
  if (deltaMs <= 5 * 60 * 1000) {
    weight += 0.25;
    signals.push(`Temporal proximity (${Math.round(deltaMs / 1000)}s apart)`);
  } else if (deltaMs <= CORRELATION_WINDOW_MS) {
    weight += 0.15;
    signals.push(`Within 30m correlation window (${Math.round(deltaMs / 60000)}m apart)`);
  }

  // 2. Source IP / Flow continuity (max 0.30)
  if (sameFlow) {
    weight += 0.3;
    signals.push(`Shared Suricata flow_id ${a.flowId}`);
  } else if (pivot) {
    weight += 0.25;
    signals.push(`Target ${second.ip} later became a source`);
  } else if (sameSource) {
    weight += 0.2;
    signals.push(`Shared source IP ${a.ip}`);
  }

  // 3. Target asset / subnet / port-protocol affinity (max 0.30)
  const metaA = ASSET_METADATA[a.asset];
  const metaB = ASSET_METADATA[b.asset];
  if (a.asset === b.asset) {
    weight += 0.25;
    signals.push(`Shared target asset ${a.asset}`);
  } else if (metaA && metaB && metaA.subnet === metaB.subnet) {
    weight += 0.15;
    signals.push(`Same subnet adjacency (${metaA.subnet} across ${a.asset} -> ${b.asset})`);
  } else if (a.destPort && b.destPort && a.destPort === b.destPort && a.proto === b.proto) {
    weight += 0.12;
    signals.push(`Matching protocol/port (${a.proto || 'TCP'}/${a.destPort})`);
  }

  // 4. Causal kill-chain tactic progression (max 0.25)
  const firstMitre = mapEventToMitre(first);
  const secondMitre = mapEventToMitre(second);
  const firstStage = firstMitre && tacticStage(firstMitre.tactic);
  const secondStage = secondMitre && tacticStage(secondMitre.tactic);
  const stageDiff = firstStage && secondStage ? secondStage - firstStage : 0;

  let relationshipType = 'CORRELATED_ACTIVITY';
  let stageKind: 'observed' | 'inferred' = 'observed';

  if (stageDiff > 0 && deltaMs <= CORRELATION_WINDOW_MS) {
    weight += 0.25;
    signals.push(
      `Kill-chain progression (${firstMitre!.tactic} -> ${secondMitre!.tactic})`
    );
    relationshipType = 'PROGRESSED_TO';
    stageKind = stageDiff === 1 ? 'observed' : 'inferred';
  } else if (
    a.asset === b.asset &&
    (a.event === b.event || (firstMitre && firstMitre.tactic === secondMitre?.tactic))
  ) {
    weight += 0.15;
    signals.push(
      a.event === b.event
        ? `Same alert repeated against ${a.asset}`
        : `Repeated ${firstMitre!.tactic} activity against ${a.asset}`
    );
    relationshipType = 'REPEATED_TARGETING';
  }

  // Critical guard: never link events that share only an IP without temporal/asset/causal evidence
  const nonIpSignals = signals.filter((s) => !s.startsWith('Shared source IP'));
  if (nonIpSignals.length === 0 || signals.length < MIN_SIGNAL_COUNT) {
    return {
      weight: 0,
      signals: [],
      relationshipType: 'UNRELATED',
      stageKind: 'observed',
    };
  }

  return {
    weight: Math.min(1, Number(weight.toFixed(2))),
    signals,
    relationshipType,
    stageKind,
  };
}

export interface BuildOptions {
  /** Event ID to stored incident ID. Events of one stored incident always stay together. */
  incidentOf?: Map<string, string>;
  /** Picks the surviving ID when a group touches one or more stored incidents. */
  chooseId?: (existingIds: string[]) => string;
}

export function buildAttackIncidents(
  rawEvents: CorrelatableEvent[],
  options: BuildOptions = {}
): AttackIncident[] {
  if (rawEvents.length === 0) return [];

  // Sort chronologically
  const events = [...rawEvents].sort((a, b) => parseTimestampMs(a) - parseTimestampMs(b));

  // Build adjacency graph using multi-signal correlation threshold
  const n = events.length;
  const parent = Array.from({ length: n }, (_, i) => i);
  // Each event keeps only its strongest link to an earlier one: enough to explain the chain,
  // without storing every pair when one source raises hundreds of alerts.
  const bestLink: Array<{ i: number; j: number; score: PairLinkScore } | null> = Array(n).fill(null);

  const find = (x: number): number => {
    while (parent[x] !== x) {
      parent[x] = parent[parent[x]];
      x = parent[x];
    }
    return x;
  };
  const unite = (x: number, y: number) => {
    const rx = find(x);
    const ry = find(y);
    if (rx !== ry) parent[ry] = rx;
  };

  for (let i = 0; i < n; i += 1) {
    for (let j = i + 1; j < n; j += 1) {
      const score = scoreEventPair(events[i], events[j]);
      if (score.weight >= MIN_LINK_WEIGHT && score.signals.length >= MIN_SIGNAL_COUNT) {
        unite(i, j);
        const best = bestLink[j];
        if (!best || score.weight >= best.score.weight) bestLink[j] = { i, j, score };
      }
    }
  }

  const storedRoot = new Map<string, number>();
  events.forEach((ev, i) => {
    const stored = options.incidentOf?.get(ev.id);
    if (!stored) return;
    const root = storedRoot.get(stored);
    if (root === undefined) storedRoot.set(stored, i);
    else unite(root, i);
  });

  // Group connected components
  const groups = new Map<number, number[]>();
  for (let i = 0; i < n; i += 1) {
    const root = find(i);
    const list = groups.get(root) || [];
    list.push(i);
    groups.set(root, list);
  }

  const incidents: AttackIncident[] = [];

  for (const memberIndices of groups.values()) {
    const groupEvents = memberIndices.map((idx) => events[idx]);
    const groupLinks = memberIndices.flatMap((idx) => bestLink[idx] ?? []);

    const uniqueIps = Array.from(new Set(groupEvents.map((e) => e.ip)));
    const uniqueAssets = Array.from(new Set(groupEvents.map((e) => e.asset)));

    const mitreMap = new Map<string, MitreTechniqueHit>();
    const observedTacticsSet = new Set<string>();
    const inferredStagesSet = new Set<string>();

    for (const ev of groupEvents) {
      const m = mapEventToMitre(ev);
      if (!m) continue;
      observedTacticsSet.add(m.tactic);
      const existing = mitreMap.get(m.techniqueId);
      if (existing) {
        existing.evidenceEventIds.push(ev.id);
        if (m.basis === 'rule_metadata' && existing.basis !== m.basis) {
          existing.basis = m.basis;
          existing.evidence = m.evidence;
        }
      } else {
        mitreMap.set(m.techniqueId, {
          techniqueId: m.techniqueId,
          techniqueName: m.techniqueName,
          tactic: m.tactic,
          stageKind: 'observed',
          evidenceEventIds: [ev.id],
          basis: m.basis,
          evidence: m.evidence,
        });
      }
    }

    // Separate Correlation Score, Severity, and ML Confidence
    const maxSeverityRank = Math.max(...groupEvents.map((e) => SEVERITY_RANK[e.severity]));
    const severity = (Object.keys(SEVERITY_RANK) as SeverityLevel[]).find(
      (k) => SEVERITY_RANK[k] === maxSeverityRank
    ) || 'MEDIUM';

    const confValues = groupEvents
      .map((e) => e.confidence)
      .filter((c): c is number => typeof c === 'number' && c > 0);
    const mlConfidence =
      confValues.length > 0
        ? Math.round(confValues.reduce((sum, v) => sum + v, 0) / confValues.length)
        : null;

    let correlationScore: number;
    if (groupEvents.length === 1) {
      correlationScore = 25; // Single isolated event without multi-event corroboration
    } else {
      const avgWeight =
        groupLinks.length > 0
          ? groupLinks.reduce((s, l) => s + l.score.weight, 0) / groupLinks.length
          : 0.5;
      const tacticBonus = Math.min(20, Math.max(0, observedTacticsSet.size - 1) * 10);
      const volumeBonus = Math.min(15, (groupEvents.length - 1) * 5);
      correlationScore = Math.min(99, Math.round(avgWeight * 65 + tacticBonus + volumeBonus));
    }

    const firstSeen = new Date(parseTimestampMs(groupEvents[0])).toISOString();
    const lastSeen = new Date(
      parseTimestampMs(groupEvents[groupEvents.length - 1])
    ).toISOString();

    const originTypes = new Set(groupEvents.map((e) => e.sourceType));
    const originType: AttackIncident['originType'] =
      originTypes.size > 1
        ? 'mixed'
        : originTypes.has('suricata_eve')
        ? 'suricata_eve'
        : originTypes.has('simulated')
        ? 'simulated'
        : 'correlated';

    const existingIds = [
      ...new Set(groupEvents.flatMap((e) => options.incidentOf?.get(e.id) ?? [])),
    ];
    // A new incident is named after its first event, so retrying a failed save gives the same ID.
    const incidentId =
      existingIds.length > 0 && options.chooseId
        ? options.chooseId(existingIds)
        : `inc-${crypto.createHash('sha256').update(groupEvents[0].id).digest('hex').slice(0, 16)}`;

    const observedStages = Array.from(observedTacticsSet);
    const assetText =
      uniqueAssets.length > 3
        ? `${uniqueAssets.slice(0, 3).join(', ')} +${uniqueAssets.length - 3} more`
        : uniqueAssets.join(', ');
    const title =
      groupEvents.length === 1
        ? `${groupEvents[0].event} on ${uniqueAssets[0]}`
        : observedStages.length > 1
        ? `${observedStages.join(' → ')} Chain (${assetText})`
        : `${groupEvents.length} related alerts: ${observedStages[0] ?? groupEvents[0].event} (${assetText})`;

    const nodes: AttackGraphNodeData[] = [];
    const addedNodeIds = new Set<string>();
    const addNode = (node: AttackGraphNodeData) => {
      if (!addedNodeIds.has(node.id)) {
        addedNodeIds.add(node.id);
        nodes.push(node);
      }
    };

    const incidentNodeId = incidentId;
    addNode({
      id: incidentNodeId,
      nodeType: 'incident',
      label: title,
      subtitle: `Correlation ${correlationScore}/100 · ${severity}`,
      severity,
      timestamp: lastSeen,
    });

    const edges: AttackRelationshipEdge[] = [];
    const timeline: AttackTimelineEntry[] = [];

    for (const ev of groupEvents) {
      const m = mapEventToMitre(ev);
      const ipNodeId = `ip-${ev.ip}`;
      const assetNodeId = `asset-${ev.asset}`;
      const eventNodeType = ev.sourceType === 'suricata_eve' ? 'event' : 'alert';
      const eventNodeId = `${eventNodeType}-${ev.id}`;
      const observedAt = new Date(parseTimestampMs(ev)).toISOString();

      addNode({
        id: ipNodeId,
        nodeType: 'ip',
        label: ev.ip,
        subtitle: ev.geoOrigin,
      });

      addNode({
        id: assetNodeId,
        nodeType: 'asset',
        label: ev.asset,
        subtitle: ASSET_METADATA[ev.asset]?.tier
          ? `Tier: ${ASSET_METADATA[ev.asset].tier}`
          : 'Observed Host',
      });

      addNode({
        id: eventNodeId,
        nodeType: eventNodeType,
        label: ev.event,
        subtitle: `${m?.techniqueId ?? 'No ATT&CK mapping'} · ${ev.proto || 'TCP'}${ev.destPort ? `/${ev.destPort}` : ''}`,
        severity: ev.severity,
        mitreTechniqueId: m?.techniqueId,
        mitreTactic: m?.tactic,
        stageKind: 'observed',
        timestamp: observedAt,
        metadata: {
          mitreEvidence: m?.evidence ?? 'Nothing in this alert supports a technique',
          payloadSnippet: ev.payloadSnippet,
          sourceType: ev.sourceType,
          confidence: ev.confidence,
        },
      });

      edges.push({
        id: `edge-${crypto.createHash('md5').update(`${ipNodeId}->${eventNodeId}`).digest('hex').slice(0, 12)}`,
        incidentId,
        sourceNodeId: ipNodeId,
        sourceNodeType: 'ip',
        sourceLabel: ev.ip,
        targetNodeId: eventNodeId,
        targetNodeType: eventNodeType,
        targetLabel: ev.event,
        relationshipType: 'INITIATED',
        stageKind: 'observed',
        mitreTechniqueId: m?.techniqueId,
        mitreTechniqueName: m?.techniqueName,
        evidenceSummary: `Observed ${ev.sourceType} event from ${ev.ip}${ev.srcPort ? `:${ev.srcPort}` : ''} (${ev.payloadSnippet.slice(0, 120)})`,
        evidenceRefs: [ev.id],
        correlationWeight: 1,
        edgeSource: ev.sourceType,
        observedAt,
      });

      edges.push({
        id: `edge-${crypto.createHash('md5').update(`${eventNodeId}->${assetNodeId}`).digest('hex').slice(0, 12)}`,
        incidentId,
        sourceNodeId: eventNodeId,
        sourceNodeType: eventNodeType,
        sourceLabel: ev.event,
        targetNodeId: assetNodeId,
        targetNodeType: 'asset',
        targetLabel: ev.asset,
        relationshipType: 'TARGETED',
        stageKind: 'observed',
        mitreTechniqueId: m?.techniqueId,
        mitreTechniqueName: m?.techniqueName,
        evidenceSummary: `Target asset ${ev.asset}${ev.destPort ? ` port ${ev.destPort}` : ''} impacted (${ev.severity})`,
        evidenceRefs: [ev.id],
        correlationWeight: 1,
        edgeSource: ev.sourceType,
        observedAt,
      });

      edges.push({
        id: `edge-${crypto.createHash('md5').update(`${assetNodeId}->${incidentNodeId}-${ev.id}`).digest('hex').slice(0, 12)}`,
        incidentId,
        sourceNodeId: assetNodeId,
        sourceNodeType: 'asset',
        sourceLabel: ev.asset,
        targetNodeId: incidentNodeId,
        targetNodeType: 'incident',
        targetLabel: title,
        relationshipType: 'CORRELATED_TO_INCIDENT',
        stageKind: 'observed',
        mitreTechniqueId: m?.techniqueId,
        mitreTechniqueName: m?.techniqueName,
        evidenceSummary: `Asset ${ev.asset} associated with ${ev.event} in incident ${incidentId}`,
        evidenceRefs: [ev.id],
        correlationWeight: Number((correlationScore / 100).toFixed(2)),
        edgeSource: 'attack_chain_engine',
        observedAt,
      });

      timeline.push({
        id: `tl-${ev.id}`,
        timestamp: observedAt,
        eventId: ev.id,
        title: ev.event,
        category: ev.category || ev.attackVector || m?.tactic || 'Unclassified',
        srcIp: ev.ip,
        asset: ev.asset,
        severity: ev.severity,
        stageKind: 'observed',
        mitreTechniqueId: m?.techniqueId,
        mitreTactic: m?.tactic,
        evidenceSummary: ev.payloadSnippet,
        sourceType: ev.sourceType,
      });
    }

    // Add causal correlation edges between events (never inventing phantom nodes)
    for (const link of groupLinks) {
      const evA = events[link.i];
      const evB = events[link.j];
      const tA = parseTimestampMs(evA);
      const tB = parseTimestampMs(evB);
      const firstEv = tA <= tB ? evA : evB;
      const secondEv = tA <= tB ? evB : evA;
      const firstId = `${firstEv.sourceType === 'suricata_eve' ? 'event' : 'alert'}-${firstEv.id}`;
      const secondId = `${secondEv.sourceType === 'suricata_eve' ? 'event' : 'alert'}-${secondEv.id}`;
      const mSecond = mapEventToMitre(secondEv);
      const mFirst = mapEventToMitre(firstEv);

      if (link.score.stageKind === 'inferred') {
        inferredStagesSet.add(
          `Inferred progression: ${mFirst?.tactic} -> ${mSecond?.tactic}`
        );
      }

      edges.push({
        id: `edge-${crypto.createHash('md5').update(`${firstId}->${secondId}`).digest('hex').slice(0, 12)}`,
        incidentId,
        sourceNodeId: firstId,
        sourceNodeType: firstEv.sourceType === 'suricata_eve' ? 'event' : 'alert',
        sourceLabel: firstEv.event,
        targetNodeId: secondId,
        targetNodeType: secondEv.sourceType === 'suricata_eve' ? 'event' : 'alert',
        targetLabel: secondEv.event,
        relationshipType: link.score.relationshipType,
        stageKind: link.score.stageKind,
        mitreTechniqueId: mSecond?.techniqueId,
        mitreTechniqueName: mSecond?.techniqueName,
        evidenceSummary: link.score.signals.join('; '),
        evidenceRefs: [firstEv.id, secondEv.id],
        correlationWeight: link.score.weight,
        edgeSource:
          link.score.stageKind === 'inferred'
            ? 'causal_inference'
            : 'temporal_correlator',
        observedAt: new Date(parseTimestampMs(secondEv)).toISOString(),
      });
    }

    const summary =
      groupEvents.length === 1
        ? `Single observed event (${groupEvents[0].event}) from ${uniqueIps[0]} targeting ${uniqueAssets[0]}. Correlation score remains low (${correlationScore}/100) pending corroborating events.`
        : `Correlated ${groupEvents.length} events across ${uniqueIps.length} source IP(s) and ${uniqueAssets.length} asset(s). Observed tactics: ${observedStages.join(', ') || 'none identified'}.${
            inferredStagesSet.size > 0
              ? ` Inferred transitions: ${Array.from(inferredStagesSet).join('; ')}.`
              : ''
          }`;

    incidents.push({
      id: incidentId,
      title,
      summary,
      status: 'OPEN', // only an analyst moves an incident out of OPEN
      severity,
      correlationScore,
      mlConfidence,
      affectedAssets: uniqueAssets,
      sourceIps: uniqueIps,
      mitreTactics: observedStages,
      mitreTechniques: Array.from(mitreMap.values()),
      observedStages,
      inferredStages: Array.from(inferredStagesSet),
      eventCount: groupEvents.length,
      originType,
      firstSeen,
      lastSeen,
      nodes,
      edges,
      timeline,
    });
  }

  return incidents.sort((a, b) => b.correlationScore - a.correlationScore);
}

export async function persistAttackIncidents(
  incidents: AttackIncident[]
): Promise<PersistenceStatus> {
  const { writeClient } = getSupabaseClients();
  if (!writeClient) {
    return missingWriteClientStatus();
  }

  if (incidents.length === 0) {
    return { persisted: true, target: 'supabase', recordsWritten: 0 };
  }

  const incidentRows = incidents.map((inc) => ({
    id: inc.id,
    title: inc.title,
    summary: inc.summary,
    // status is left out on purpose: new rows default to OPEN and existing ones keep the analyst's choice
    severity: inc.severity,
    correlation_score: inc.correlationScore,
    ml_confidence: inc.mlConfidence,
    affected_assets: inc.affectedAssets,
    source_ips: inc.sourceIps,
    mitre_tactics: inc.mitreTactics,
    mitre_techniques: inc.mitreTechniques,
    observed_stages: inc.observedStages,
    inferred_stages: inc.inferredStages,
    event_count: inc.eventCount,
    origin_type: inc.originType,
    first_seen: inc.firstSeen,
    last_seen: inc.lastSeen,
    updated_at: new Date().toISOString(),
  }));

  const { error: incError } = await writeClient
    .from('incidents')
    .upsert(incidentRows, { onConflict: 'id' });

  if (incError) {
    return formatSupabaseError(incError, 'Failed to persist incidents');
  }

  const relRows = incidents.flatMap((inc) =>
    inc.edges.map((e) => ({
      id: e.id,
      incident_id: e.incidentId,
      source_node_id: e.sourceNodeId,
      source_node_type: e.sourceNodeType,
      source_label: e.sourceLabel,
      target_node_id: e.targetNodeId,
      target_node_type: e.targetNodeType,
      target_label: e.targetLabel,
      relationship_type: e.relationshipType,
      stage_kind: e.stageKind,
      mitre_technique_id: e.mitreTechniqueId ?? null,
      mitre_technique_name: e.mitreTechniqueName ?? null,
      evidence_summary: e.evidenceSummary,
      evidence_refs: e.evidenceRefs,
      correlation_weight: e.correlationWeight,
      edge_source: e.edgeSource,
      observed_at: e.observedAt,
    }))
  );

  if (relRows.length > 0) {
    const { error: relError } = await writeClient
      .from('incident_relationships')
      .upsert(relRows, { onConflict: 'id' });

    if (relError) {
      return formatSupabaseError(relError, 'Failed to persist incident_relationships');
    }
  }

  return {
    persisted: true,
    target: 'supabase',
    recordsWritten: incidentRows.length + relRows.length,
  };
}

export async function fetchPersistedAttackChains(): Promise<{
  incidents: AttackIncident[];
  persistence: PersistenceStatus;
}> {
  const { readClient } = getSupabaseClients();
  if (!readClient) {
    return {
      incidents: [],
      persistence: missingWriteClientStatus('Supabase read client not configured.'),
    };
  }

  const { data: incidentRows, error: incErr } = await readClient
    .from('incidents')
    .select('*')
    .order('last_seen', { ascending: false })
    .limit(50);

  if (incErr) {
    return {
      incidents: [],
      persistence: formatSupabaseError(incErr, 'Failed to read incidents from Supabase'),
    };
  }

  const relRows: Array<Record<string, any>> = [];
  const incidentIds = (incidentRows || []).map((r) => r.id);
  for (let page = 0; page < 5 && incidentIds.length > 0; page += 1) {
    const { data, error } = await readClient
      .from('incident_relationships')
      .select('*')
      .in('incident_id', incidentIds)
      .order('observed_at', { ascending: false })
      .range(page * 1000, page * 1000 + 999);
    if (error) {
      return {
        incidents: [],
        persistence: formatSupabaseError(error, 'Failed to read incident_relationships from Supabase'),
      };
    }
    relRows.push(...(data || []));
    if ((data || []).length < 1000) break;
  }
  relRows.reverse(); // newest pages first when limited, but shown oldest to newest

  const edgesByIncident = new Map<string, AttackRelationshipEdge[]>();
  for (const row of relRows) {
    const edge: AttackRelationshipEdge = {
      id: row.id,
      incidentId: row.incident_id,
      sourceNodeId: row.source_node_id,
      sourceNodeType: row.source_node_type,
      sourceLabel: row.source_label,
      targetNodeId: row.target_node_id,
      targetNodeType: row.target_node_type,
      targetLabel: row.target_label,
      relationshipType: row.relationship_type,
      stageKind: row.stage_kind,
      mitreTechniqueId: row.mitre_technique_id ?? undefined,
      mitreTechniqueName: row.mitre_technique_name ?? undefined,
      evidenceSummary: row.evidence_summary,
      evidenceRefs: Array.isArray(row.evidence_refs) ? row.evidence_refs : [],
      correlationWeight: Number(row.correlation_weight || 0),
      edgeSource: row.edge_source,
      observedAt: row.observed_at,
    };
    const list = edgesByIncident.get(edge.incidentId) || [];
    list.push(edge);
    edgesByIncident.set(edge.incidentId, list);
  }

  const incidents: AttackIncident[] = (incidentRows || []).map((row) => {
    const edges = edgesByIncident.get(row.id) || [];
    const nodeMap = new Map<string, AttackGraphNodeData>();

    for (const e of edges) {
      if (!nodeMap.has(e.sourceNodeId)) {
        nodeMap.set(e.sourceNodeId, {
          id: e.sourceNodeId,
          nodeType: e.sourceNodeType,
          label: e.sourceLabel,
          mitreTechniqueId: e.mitreTechniqueId,
          stageKind: e.stageKind,
          timestamp: e.observedAt,
        });
      }
      if (!nodeMap.has(e.targetNodeId)) {
        nodeMap.set(e.targetNodeId, {
          id: e.targetNodeId,
          nodeType: e.targetNodeType,
          label: e.targetLabel,
          mitreTechniqueId: e.mitreTechniqueId,
          stageKind: e.stageKind,
          timestamp: e.observedAt,
        });
      }
    }

    const timeline: AttackTimelineEntry[] = edges
      .filter((e) => e.sourceNodeType === 'ip' && (e.targetNodeType === 'event' || e.targetNodeType === 'alert'))
      .map((e) => ({
        id: `tl-${e.id}`,
        timestamp: e.observedAt,
        eventId: e.evidenceRefs[0] || e.targetNodeId,
        title: e.targetLabel,
        category: e.mitreTechniqueName || e.relationshipType,
        srcIp: e.sourceLabel,
        asset:
          edges.find((t) => t.sourceNodeId === e.targetNodeId && t.targetNodeType === 'asset')
            ?.targetLabel || 'unknown',
        severity: row.severity,
        stageKind: e.stageKind,
        mitreTechniqueId: e.mitreTechniqueId,
        evidenceSummary: e.evidenceSummary,
        sourceType: e.edgeSource,
      }));

    return {
      id: row.id,
      title: row.title,
      summary: row.summary,
      status: row.status,
      severity: row.severity,
      correlationScore: Number(row.correlation_score || 0),
      mlConfidence: row.ml_confidence !== null && row.ml_confidence !== undefined ? Number(row.ml_confidence) : null,
      affectedAssets: row.affected_assets || [],
      sourceIps: row.source_ips || [],
      mitreTactics: row.mitre_tactics || [],
      mitreTechniques: Array.isArray(row.mitre_techniques) ? row.mitre_techniques : [],
      observedStages: row.observed_stages || [],
      inferredStages: row.inferred_stages || [],
      eventCount: Number(row.event_count || 0),
      originType: row.origin_type || 'correlated',
      firstSeen: row.first_seen,
      lastSeen: row.last_seen,
      nodes: Array.from(nodeMap.values()),
      edges,
      timeline,
    };
  });

  return {
    incidents,
    persistence: { persisted: true, target: 'supabase', recordsWritten: incidents.length },
  };
}
