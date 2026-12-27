import crypto from 'node:crypto';
import modelJson from '../models/behavior-model.json' with { type: 'json' };
import type { CorrelatableEvent, NormalizedSuricataEvent } from '../types.ts';
import { buildFeatures, type FlowSample } from './behaviorFeatures.ts';

interface BehaviorModel {
  features: string[];
  /** Level that 99.9% of normal training connections stay under, for each count. */
  usual: Record<string, number>;
  threshold: number;
  scale: number;
  trees: Array<{ feature: number[]; value: number[]; right: number[] }>;
}

export const behaviorModel = modelJson as unknown as BehaviorModel;

/** Isolation Forest score from 0 to 1. Higher means easier to separate from normal traffic. */
export function anomalyScore(row: number[]): number {
  let total = 0;
  for (const { feature, value, right } of behaviorModel.trees) {
    let node = 0;
    while (feature[node] >= 0) node = row[feature[node]] <= value[node] ? node + 1 : right[node];
    total += value[node];
  }
  return 2 ** -(total / (behaviorModel.trees.length * behaviorModel.scale));
}

const REASONS: Record<string, string> = {
  src_flows: 'connections opened by this source',
  src_hosts: 'different machines contacted',
  src_ports: 'different ports tried',
  pair_flows: 'connections to the same machine',
  pair_ports: 'ports tried on the same machine',
  dst_flows: 'connections arriving at the target',
  dst_sources: 'sources contacting the target',
};

/** The counts that are above normal, or null when there is nothing concrete to tell the analyst. */
function explain(row: number[]): string | null {
  const unusual = Object.entries(behaviorModel.usual)
    .map(([name, usual]) => ({ name, value: row[behaviorModel.features.indexOf(name)], usual }))
    .filter((r) => r.value > r.usual)
    .sort((a, b) => b.value / Math.max(1, b.usual) - a.value / Math.max(1, a.usual))
    .slice(0, 3);
  if (unusual.length === 0) return null;
  return unusual
    .map((r) => `${Math.round(r.value)} ${REASONS[r.name]} in 60 s (normally up to ${Math.round(r.usual)})`)
    .join('; ');
}

const KEEP_S = 600;
const MAX_KEPT = 50_000;
const ALERT_EVERY_S = 300;

function toSample(ev: NormalizedSuricataEvent): FlowSample | null {
  const flow = (ev.rawEve.flow || {}) as Record<string, unknown>;
  const tcp = (ev.rawEve.tcp || {}) as Record<string, unknown>;
  const start = Date.parse(String(flow.start)) / 1000;
  const end = Date.parse(String(flow.end)) / 1000;
  if (!Number.isFinite(start) || !Number.isFinite(end)) return null;
  return {
    id: ev.id,
    start,
    duration: Math.max(0, end - start),
    src: ev.srcIp,
    dst: ev.destIp,
    dport: ev.destPort ?? 0,
    proto: ev.proto,
    pktsOut: Number(flow.pkts_toserver) || 0,
    pktsIn: Number(flow.pkts_toclient) || 0,
    bytesOut: Number(flow.bytes_toserver) || 0,
    bytesIn: Number(flow.bytes_toclient) || 0,
    rst: tcp.rst === true,
    fin: tcp.fin === true,
  };
}

/**
 * Compares finished connections with normal traffic. Returns at most one alert per source every
 * five minutes. Passing the same connections again gives the same alerts, so a retry is harmless.
 */
export function createBehaviorDetector() {
  let recent = new Map<string, FlowSample>();

  return function detect(events: NormalizedSuricataEvent[]): CorrelatableEvent[] {
    const fresh = new Set<string>();
    for (const ev of events) {
      const sample = toSample(ev);
      if (!sample) continue;
      recent.set(sample.id, sample);
      fresh.add(sample.id);
    }
    if (fresh.size === 0) return [];

    const flows = [...recent.values()].sort((a, b) => a.start - b.start);
    const rows = buildFeatures(flows);
    const groups = new Map<string, { flow: FlowSample; reason: string; score: number; targets: Set<string> }>();
    flows.forEach((flow, i) => {
      if (!fresh.has(flow.id)) return;
      const score = anomalyScore(rows[i]);
      if (score < behaviorModel.threshold) return;
      const reason = explain(rows[i]);
      if (!reason) return;
      const key = `${flow.src}|${Math.floor(flow.start / ALERT_EVERY_S)}`;
      const group = groups.get(key);
      const targets = (group?.targets ?? new Set<string>()).add(flow.dst);
      if (!group || score > group.score) groups.set(key, { flow, reason, score, targets });
    });

    const newest = flows[flows.length - 1].start;
    recent = new Map(
      flows.filter((f) => f.start > newest - KEEP_S).slice(-MAX_KEPT).map((f) => [f.id, f])
    );

    return [...groups].map(([key, { flow, reason, score, targets }]) => {
      const observedAtIso = new Date(flow.start * 1000).toISOString();
      return {
        id: `beh-${crypto.createHash('sha256').update(key).digest('hex').slice(0, 16)}`,
        severity: 'MEDIUM' as const, // unusual is not the same as malicious
        event: 'Unusual network behavior',
        ip: flow.src,
        destIp: flow.dst,
        asset: flow.dst,
        timestamp: observedAtIso.slice(11, 19),
        observedAtIso,
        status: 'UNREVIEWED' as const,
        confidence: null, // the score is not a probability
        payloadSnippet: `Unusual, not proof of an attack: ${reason}.${
          targets.size > 1 ? ` ${targets.size} targets involved.` : ''
        } Anomaly score ${score.toFixed(3)}, alert level ${behaviorModel.threshold.toFixed(3)}.`,
        geoOrigin: 'Unknown',
        attackVector: 'Behavior model (Isolation Forest)',
        sourceType: 'suricata_eve' as const,
        proto: flow.proto,
        category: 'Behavior model',
      };
    });
  };
}

let liveDetector = createBehaviorDetector();

/** The live sensor's detector. */
export function detectUnusualBehavior(events: NormalizedSuricataEvent[]): CorrelatableEvent[] {
  return liveDetector(events);
}

export function resetBehaviorDetectorForTest() {
  liveDetector = createBehaviorDetector();
}
