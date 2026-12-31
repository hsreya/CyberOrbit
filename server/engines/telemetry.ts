import { formatSupabaseError, getSupabaseClients, missingWriteClientStatus } from '../db/supabaseAdmin.ts';
import { LIVE_SOURCES, type PersistenceStatus } from '../types.ts';

const WINDOW_MINUTES = 60;
const BUCKET_MINUTES = 5;
const PAGE_SIZE = 1000; // Supabase returns at most 1000 rows per request
const MAX_PAGES = 5;

export interface TelemetryBucket {
  start: string;
  bytes: number;
  flows: number;
  alerts: number;
}

export interface LiveTelemetry {
  windowMinutes: number;
  bucketMinutes: number;
  series: TelemetryBucket[];
  totals: { bytes: number; flows: number; unreviewedAlerts: number; reviewedAlerts: number };
  /** True when the window held more flows than were read, so totals are a lower bound. */
  truncated: boolean;
}

/** Summarises stored Suricata records only. Simulated and manual rows are excluded. */
export async function getLiveTelemetry(
  now = Date.now()
): Promise<{ telemetry: LiveTelemetry | null; persistence: PersistenceStatus }> {
  const { readClient } = getSupabaseClients();
  if (!readClient) {
    return { telemetry: null, persistence: missingWriteClientStatus() };
  }

  const bucketMs = BUCKET_MINUTES * 60_000;
  const bucketCount = WINDOW_MINUTES / BUCKET_MINUTES;
  const firstStart = Math.floor(now / bucketMs) * bucketMs - (bucketCount - 1) * bucketMs;
  const since = new Date(firstStart).toISOString();
  const series: TelemetryBucket[] = Array.from({ length: bucketCount }, (_, i) => ({
    start: new Date(firstStart + i * bucketMs).toISOString(),
    bytes: 0,
    flows: 0,
    alerts: 0,
  }));
  const bucketFor = (iso: string) => series[Math.floor((Date.parse(iso) - firstStart) / bucketMs)];

  const countAlerts = (statuses: string[]) =>
    readClient
      .from('anomalies')
      .select('id', { count: 'exact' })
      .in('source_type', LIVE_SOURCES)
      .in('status', statuses)
      .limit(1);

  const [alertRes, unreviewedRes, reviewedRes] = await Promise.all([
    readClient
      .from('anomalies')
      .select('observed_at')
      .in('source_type', LIVE_SOURCES)
      .gte('observed_at', since)
      .order('observed_at', { ascending: false })
      .limit(PAGE_SIZE),
    countAlerts(['UNREVIEWED']),
    countAlerts(['CONFIRMED', 'MITIGATED', 'DISMISSED']),
  ]);
  const alertError = alertRes.error || unreviewedRes.error || reviewedRes.error;
  if (alertError) {
    return { telemetry: null, persistence: formatSupabaseError(alertError, 'Failed to read alerts') };
  }
  for (const row of alertRes.data || []) {
    const bucket = bucketFor(row.observed_at);
    if (bucket) bucket.alerts += 1;
  }

  let truncated = false;
  for (let page = 0; page < MAX_PAGES; page += 1) {
    const { data, error } = await readClient
      .from('network_flows')
      .select('bytes,recorded_at')
      .eq('source_type', 'suricata_eve')
      .gte('recorded_at', since)
      .order('recorded_at', { ascending: false })
      .range(page * PAGE_SIZE, (page + 1) * PAGE_SIZE - 1);
    if (error) {
      return { telemetry: null, persistence: formatSupabaseError(error, 'Failed to read network flows') };
    }
    for (const row of data || []) {
      const bucket = bucketFor(row.recorded_at);
      if (!bucket) continue;
      bucket.flows += 1;
      bucket.bytes += Number(row.bytes || 0);
    }
    if ((data || []).length < PAGE_SIZE) break;
    truncated = page === MAX_PAGES - 1;
  }

  return {
    telemetry: {
      windowMinutes: WINDOW_MINUTES,
      bucketMinutes: BUCKET_MINUTES,
      series,
      totals: {
        bytes: series.reduce((sum, b) => sum + b.bytes, 0),
        flows: series.reduce((sum, b) => sum + b.flows, 0),
        unreviewedAlerts: unreviewedRes.count ?? 0,
        reviewedAlerts: reviewedRes.count ?? 0,
      },
      truncated,
    },
    persistence: { persisted: true, target: 'supabase' },
  };
}
