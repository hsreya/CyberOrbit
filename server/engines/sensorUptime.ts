import { createReadStream } from 'node:fs';
import readline from 'node:readline';
import { getSupabaseClients } from '../db/supabaseAdmin.ts';
import type { SensorGap, SensorHistory } from '../types.ts';

/**
 * Remembers when the sensor was running.
 *
 * The evidence is Suricata's own stats record, written every 8 seconds even without traffic. Using its
 * timestamps, not our clock, means that time in which only CyberOrbit was off does not count as a gap:
 * Suricata kept writing, and the collector catches up later.
 */
export interface Heartbeat {
  at: number;
  uptimeSec: number | null;
  drops: number | null;
}

interface Period {
  start: number;
  end: number;
  processStart: number | null;
  dropped: number;
  dropCounter: number;
}

export const SENSOR_NAME = 'suricata-eve-wsl2';
const DAY = 86_400_000;
const MAX_DAYS = 31;
const MAX_ROWS = 1000;
const RETRY_MS = 60_000;
/** Start times are derived from the uptime in whole seconds, so allow a small difference. */
const SAME_PROCESS_MS = 30_000;

export function staleAfterMs(): number {
  // Suricata writes a stats record every 8 seconds by default, even with no traffic.
  const configured = Number(process.env.SURICATA_STALE_AFTER_MS);
  return Number.isFinite(configured) && configured >= 10_000 ? configured : 60_000;
}

const sameProcess = (a: number | null, b: number | null) =>
  a === null || b === null || Math.abs(a - b) <= SAME_PROCESS_MS;

/** Adds heartbeats to the last period, or starts new ones. Returns every period that changed. */
export function extendPeriods(last: Period | null, beats: Heartbeat[], gapMs = staleAfterMs()): Period[] {
  const changed: Period[] = [];
  let current = last && { ...last };
  for (const beat of [...beats].sort((a, b) => a.at - b.at)) {
    if (current && beat.at <= current.end) continue; // already counted
    const processStart = beat.uptimeSec === null ? null : beat.at - beat.uptimeSec * 1000;
    const same = current !== null && sameProcess(current.processStart, processStart);
    const counter = beat.drops ?? (same ? current!.dropCounter : 0);
    // The counter starts at zero with every start of Suricata. What it held before our first record is unknown.
    const dropped = current ? Math.max(0, counter - (same ? current.dropCounter : 0)) : 0;
    if (current && same && beat.at - current.end <= gapMs) {
      current.end = beat.at;
      current.dropped += dropped;
      current.dropCounter = counter;
      if (changed.at(-1) !== current) changed.push(current);
    } else {
      current = { start: beat.at, end: beat.at, processStart, dropped, dropCounter: counter };
      changed.push(current);
    }
  }
  return changed;
}

/** Reads the heartbeats that are still in Suricata's log. */
async function readHeartbeats(evePath: string, after: number): Promise<Heartbeat[]> {
  const beats: Heartbeat[] = [];
  const input = createReadStream(evePath, { encoding: 'utf8', highWaterMark: 1024 * 1024 });
  try {
    for await (const line of readline.createInterface({ input, crlfDelay: Infinity })) {
      if (!line.includes('"stats"')) continue;
      try {
        const raw = JSON.parse(line);
        const at = Date.parse(raw.timestamp);
        if (raw.event_type !== 'stats' || !(at > after)) continue;
        beats.push({ at, uptimeSec: raw.stats?.uptime ?? null, drops: raw.stats?.capture?.kernel_drops ?? null });
      } catch {
        // A line still being written. The collector reads it on its next poll.
      }
    }
  } finally {
    input.destroy();
  }
  return beats;
}

const iso = (ms: number) => new Date(ms).toISOString();
const toRow = (p: Period) => ({
  sensor_name: SENSOR_NAME,
  started_at: iso(p.start),
  ended_at: iso(p.end),
  process_started_at: p.processStart === null ? null : iso(p.processStart),
  packets_dropped: p.dropped,
  drop_counter: p.dropCounter,
});
const fromRow = (r: Record<string, any>): Period => ({
  start: Date.parse(r.started_at),
  end: Date.parse(r.ended_at),
  processStart: r.process_started_at ? Date.parse(r.process_started_at) : null,
  dropped: Number(r.packets_dropped),
  dropCounter: Number(r.drop_counter),
});

/** Null means: read the last saved period and the log again before going on. */
let state: { evePath: string; last: Period | null } | null = null;
let retryAt = 0;

export function resetSensorUptimeForTest() {
  state = null;
  retryAt = 0;
}

/**
 * Saves new heartbeats. The first call, and the first after a failed save, also reads the log, so time
 * that was not saved is filled in. Never throws: a problem here must not stop alerts from being stored.
 */
export async function recordHeartbeats(evePath: string, beats: Heartbeat[]): Promise<void> {
  const { writeClient } = getSupabaseClients();
  if (!writeClient) return;
  if (state?.evePath !== evePath) state = null;
  if (!state && Date.now() < retryAt) return;
  try {
    let last = state?.last ?? null;
    let fresh = beats;
    if (!state) {
      const saved = await writeClient
        .from('sensor_uptime')
        .select('*')
        .eq('sensor_name', SENSOR_NAME)
        .order('started_at', { ascending: false })
        .limit(1)
        .maybeSingle();
      if (saved.error) throw new Error(saved.error.message);
      last = saved.data ? fromRow(saved.data) : null;
      fresh = [...(await readHeartbeats(evePath, last?.end ?? Date.now() - MAX_DAYS * DAY)), ...beats];
    }
    const changed = extendPeriods(last, fresh);
    if (changed.length > 0) {
      const { error } = await writeClient
        .from('sensor_uptime')
        .upsert(changed.map(toRow), { onConflict: 'sensor_name,started_at' });
      if (error) throw new Error(error.message);
    }
    state = { evePath, last: changed.at(-1) ?? last };
  } catch (err: unknown) {
    state = null;
    retryAt = Date.now() + RETRY_MS;
    console.warn('[uptime] Sensor history not saved, trying again in a minute:', err instanceof Error ? err.message : err);
  }
}

/** When the sensor was watching since a moment in the past, and when it was not. */
export async function getSensorHistory(since: unknown): Promise<SensorHistory> {
  const now = Date.now();
  const asked = typeof since === 'string' ? Date.parse(since) : NaN;
  const from = Number.isNaN(asked) ? now - 7 * DAY : Math.min(now, Math.max(asked, now - MAX_DAYS * DAY));
  const empty: SensorHistory = {
    available: false, error: null, from: iso(from), to: iso(now), watchedPercent: null,
    watching: false, periods: [], gaps: [],
  };
  const { readClient } = getSupabaseClients();
  if (!readClient) return { ...empty, error: 'The database is not configured.' };

  const { data, error } = await readClient
    .from('sensor_uptime')
    .select('*')
    .eq('sensor_name', SENSOR_NAME)
    .order('started_at', { ascending: false })
    .limit(MAX_ROWS);
  if (error) {
    const missing = error.code === 'PGRST205' || error.code === '42P01';
    return {
      ...empty,
      error: missing
        ? 'The sensor history is not set up yet. Run supabase/migrations/007_sensor_uptime.sql in the Supabase SQL Editor.'
        : 'The sensor history could not be read from the database.',
    };
  }

  const all = (data ?? []).map(fromRow).reverse();
  if (all.length === 0) return { ...empty, available: true };
  const newest = all[all.length - 1];
  const watching = now - newest.end <= staleAfterMs();
  if (watching) newest.end = Math.max(newest.end, now);

  // Before the first record nothing is known, so that time counts neither as watched nor as a gap.
  const start = Math.max(from, all[0].start);
  const gaps: SensorGap[] = [];
  let watched = 0;
  all.forEach((p, i) => {
    watched += Math.max(0, Math.min(p.end, now) - Math.max(p.start, start));
    const next = all[i + 1];
    if (!next && watching) return;
    const end = next ? next.start : now;
    if (end <= start || end - p.end <= staleAfterMs()) return;
    gaps.push({
      from: iso(p.end),
      to: next ? iso(end) : null,
      reason: !next || p.processStart === null || next.processStart === null
        ? 'unknown'
        : sameProcess(p.processStart, next.processStart) ? 'paused' : 'stopped',
    });
  });

  return {
    available: true,
    error: null,
    from: iso(start),
    to: iso(now),
    // Rounded down, so a gap can never look like 100%.
    watchedPercent: now > start ? Math.min(100, Math.floor((watched / (now - start)) * 100)) : null,
    watching,
    periods: all.filter((p) => p.end >= start).map((p) => ({ from: iso(p.start), to: iso(p.end), packetsDropped: p.dropped })),
    gaps: gaps.reverse(),
  };
}
