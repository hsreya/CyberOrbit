import crypto from 'node:crypto';
import net from 'node:net';
import type { CorrelatableEvent, NormalizedSuricataEvent } from '../types.ts';
import { isPrivateIp } from './mitre.ts';

/**
 * Finds computers that keep calling the same outside address at a steady pace, as infected machines do.
 * Ordinary web pages poll just as steadily, but they look their server up by name. So only addresses
 * whose name was never seen count. Settings were measured on full days of traffic, see ml/README.md.
 */
const GAPS = 10; // judged on the last 11 visits
const SAME_VISIT_S = 2; // connections opened together are one visit
const MIN_GAP_S = 5;
const MAX_GAP_S = 900;
const TOLERANCE = 0.2;
const STEADY_SHARE = 0.8;

const KEPT_CONNECTIONS = 60; // per pair
const FORGET_PAIR_S = GAPS * MAX_GAP_S;
const MAX_ENTRIES = 50_000;

interface Pair {
  src: string;
  dst: string;
  port: number;
  connections: Array<{ id: string; start: number }>;
  alert?: { day: string; trigger: string; event: CorrelatableEvent };
}

const isOutside = (ip: string) =>
  net.isIP(ip) !== 0 && !isPrivateIp(ip) && !/^(0\.|127\.|169\.254\.|22[4-9]\.|2[345]\d\.|::1?$|ff)/i.test(ip);

/** True for a real name, false for nothing or a bare address such as "203.0.113.50:8080". */
function isName(host: unknown): boolean {
  if (typeof host !== 'string' || !host.trim()) return false;
  const bare = host.trim().replace(/^\[(.*)\](:\d+)?$/, '$1');
  return net.isIP(bare) === 0 && net.isIP(bare.replace(/:\d+$/, '')) === 0;
}

/** Remembers the latest entries and forgets the oldest, so a busy network cannot fill the memory. */
function remember(set: Set<string>, key: string) {
  set.delete(key);
  set.add(key);
  if (set.size > MAX_ENTRIES) set.delete(set.values().next().value as string);
}

/** The usual gap in seconds when the latest visits are steady, otherwise null. */
export function steadyGap(starts: number[]): number | null {
  const visits = starts.filter((t, i) => i === 0 || t - starts[i - 1] > SAME_VISIT_S).slice(-(GAPS + 1));
  if (visits.length <= GAPS) return null;
  const gaps = visits.slice(1).map((t, i) => t - visits[i]);
  const sorted = [...gaps].sort((a, b) => a - b);
  const middle = (sorted[GAPS / 2 - 1] + sorted[GAPS / 2]) / 2;
  if (middle < MIN_GAP_S || middle > MAX_GAP_S) return null;
  const steady = gaps.filter((g) => Math.abs(g - middle) <= Math.max(1, TOLERANCE * middle)).length;
  return steady / GAPS >= STEADY_SHARE ? middle : null;
}

/** At most one alert per computer and address each day. Passing the same records again gives the same alert. */
export function createBeaconDetector() {
  const pairs = new Map<string, Pair>();
  const namedServers = new Set<string>(); // "computer|address|port" reached by name in a web request or TLS
  const namedAddresses = new Set<string>(); // addresses given in a DNS answer
  let newest = 0;

  function learnNames(ev: NormalizedSuricataEvent) {
    const raw = ev.rawEve as Record<string, any>;
    if (isName(raw.http?.hostname) || isName(raw.tls?.sni)) {
      remember(namedServers, `${ev.srcIp}|${ev.destIp}|${ev.destPort}`);
    }
    if (ev.eventType === 'dns' && Array.isArray(raw.dns?.answers)) {
      for (const a of raw.dns.answers) if (net.isIP(String(a?.rdata))) remember(namedAddresses, String(a.rdata));
    }
  }

  return function detect(events: NormalizedSuricataEvent[]): CorrelatableEvent[] {
    const connections: Array<{ id: string; start: number; ev: NormalizedSuricataEvent }> = [];
    for (const ev of events) {
      learnNames(ev);
      if (ev.eventType !== 'flow' || ev.proto !== 'TCP' || !isPrivateIp(ev.srcIp) || !isOutside(ev.destIp)) continue;
      const flow = (ev.rawEve.flow || {}) as Record<string, unknown>;
      const start = Date.parse(String(flow.start)) / 1000;
      if (Number.isFinite(start) && Number(flow.pkts_toclient) > 0) connections.push({ id: ev.id, start, ev });
    }

    const alerts = new Map<string, CorrelatableEvent>();
    connections.sort((a, b) => a.start - b.start);
    for (const { id, start, ev } of connections) {
      newest = Math.max(newest, start);
      const key = `${ev.srcIp}|${ev.destIp}|${ev.destPort ?? 0}`;
      const pair: Pair = pairs.get(key) ?? { src: ev.srcIp, dst: ev.destIp, port: ev.destPort ?? 0, connections: [] };
      pairs.delete(key); // re-added below, so the map stays ordered by last use
      pairs.set(key, pair);

      // The same record again: its alert may not have been saved the first time.
      if (pair.alert?.trigger === id) alerts.set(pair.alert.event.id, pair.alert.event);
      if (pair.connections.some((c) => c.id === id)) continue;
      pair.connections.push({ id, start });
      pair.connections.sort((a, b) => a.start - b.start);
      if (pair.connections.length > KEPT_CONNECTIONS) pair.connections.shift();

      if (namedServers.has(key) || namedAddresses.has(pair.dst)) continue;
      const gap = steadyGap(pair.connections.map((c) => c.start));
      const day = new Date(start * 1000).toISOString().slice(0, 10);
      if (gap === null || pair.alert?.day === day) continue;
      pair.alert = { day, trigger: id, event: toAlert(pair, key, day, start, gap) };
      alerts.set(pair.alert.event.id, pair.alert.event);
    }

    for (const [key, pair] of pairs) {
      const last = pair.connections[pair.connections.length - 1]?.start ?? 0;
      if (pairs.size <= MAX_ENTRIES && newest - last <= FORGET_PAIR_S) break; // the rest were used later
      pairs.delete(key);
    }
    return [...alerts.values()];
  };
}

function toAlert(pair: Pair, key: string, day: string, start: number, gap: number): CorrelatableEvent {
  const observedAtIso = new Date(start * 1000).toISOString();
  const pace = gap < 100 ? `${Math.round(gap)} seconds` : `${(gap / 60).toFixed(1)} minutes`;
  return {
    id: `bcn-${crypto.createHash('sha256').update(`${key}|${day}`).digest('hex').slice(0, 16)}`,
    severity: 'MEDIUM', // a sign of an infected machine, not proof
    event: 'Possible beaconing to an outside address',
    ip: pair.src,
    destIp: pair.dst,
    destPort: pair.port,
    asset: pair.src, // the computer to look at is our own
    timestamp: observedAtIso.slice(11, 19),
    observedAtIso,
    status: 'UNREVIEWED',
    confidence: null, // a timing rule gives no probability
    payloadSnippet: `Possible sign of an infected computer, not proof: ${pair.src} contacted ${pair.dst} port ${pair.port} about every ${pace}, ${GAPS + 1} times or more, and no name was seen for that address. Software that polls a fixed address looks the same.`,
    geoOrigin: 'Unknown',
    attackVector: 'Check-in timing',
    sourceType: 'suricata_eve',
    proto: 'TCP',
    category: 'Check-in timing',
  };
}

let liveDetector = createBeaconDetector();

/** The live sensor's detector. */
export function detectBeaconing(events: NormalizedSuricataEvent[]): CorrelatableEvent[] {
  return liveDetector(events);
}

export function resetBeaconDetectorForTest() {
  liveDetector = createBeaconDetector();
}
