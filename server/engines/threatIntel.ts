import { getSupabaseClients, loadServerEnv } from '../db/supabaseAdmin.ts';
import type {
  IndicatorType,
  ObservedIndicator,
  SeverityLevel,
  ThreatCacheStatus,
  ThreatProviderResult,
  ThreatProviderStatus,
  ThreatReport,
  ThreatVerdict,
} from '../types.ts';
import { parseIndicator } from './indicator.ts';
import { ProviderError, THREAT_PROVIDERS, type ProviderFinding, type ThreatProvider } from './threatProviders.ts';

/** Free plans allow few requests (VirusTotal: 500 a day), so an answer is reused for a day. */
export const CACHE_TTL_MS = 24 * 60 * 60_000;
const MAX_MEMORY_ENTRIES = 1000;
const MAX_OBSERVED = 50;
const TABLE = 'threat_intel_cache';

interface CacheEntry {
  finding: ProviderFinding;
  checkedAt: string;
}

const memory = new Map<string, CacheEntry>();
const cooldownUntil = new Map<string, number>();
const inFlight = new Map<string, Promise<ThreatProviderResult>>();
let cacheStatus: ThreatCacheStatus = { persisted: false };

export function resetThreatIntelForTest() {
  memory.clear();
  cooldownUntil.clear();
  inFlight.clear();
}

const cacheKey = (provider: string, indicator: string) => `${provider}:${indicator}`;

function remember(key: string, entry: CacheEntry) {
  memory.delete(key);
  memory.set(key, entry);
  if (memory.size > MAX_MEMORY_ENTRIES) memory.delete(memory.keys().next().value!);
}

function noteCacheError(error: { code?: string; message?: string } | null) {
  if (!error) {
    cacheStatus = { persisted: true };
    return;
  }
  const missing = error.code === 'PGRST205' || error.code === '42P01';
  cacheStatus = {
    persisted: false,
    error: missing
      ? 'Results are kept only until the server restarts, because their database table does not exist yet.'
      : 'Results are kept only until the server restarts, because the database did not accept them.',
    hint: missing ? 'Run supabase/migrations/002_threat_intel_cache.sql in the Supabase SQL Editor.' : undefined,
  };
}

async function loadCached(indicators: string[]): Promise<void> {
  const { writeClient: db } = getSupabaseClients();
  const keys = indicators.flatMap((i) => THREAT_PROVIDERS.map((p) => cacheKey(p.id, i))).filter((k) => {
    const entry = memory.get(k);
    return !entry || !isFresh(entry);
  });
  if (!db) {
    cacheStatus = { persisted: false, error: 'Results are kept only until the server restarts: no database is configured.' };
    return;
  }
  for (let i = 0; i < keys.length; i += 60) {
    const { data, error } = await db.from(TABLE).select('id,result,checked_at').in('id', keys.slice(i, i + 60));
    noteCacheError(error);
    if (error) return;
    for (const row of data || []) remember(row.id, { finding: row.result, checkedAt: row.checked_at });
  }
}

async function saveCached(indicator: string, type: IndicatorType, provider: string, entry: CacheEntry) {
  remember(cacheKey(provider, indicator), entry);
  const { writeClient: db } = getSupabaseClients();
  if (!db) return;
  const { error } = await db.from(TABLE).upsert(
    [
      {
        id: cacheKey(provider, indicator),
        indicator,
        indicator_type: type,
        provider,
        verdict: entry.finding.verdict,
        result: entry.finding,
        checked_at: entry.checkedAt,
      },
    ],
    { onConflict: 'id' }
  );
  noteCacheError(error);
}

const keyFor = (p: ThreatProvider) => (process.env[p.keyName] || '').trim();
const isConfigured = (p: ThreatProvider) => !p.keyRequired || keyFor(p).length > 0;
const isFresh = (entry: CacheEntry) => Date.now() - Date.parse(entry.checkedAt) < CACHE_TTL_MS;

export function getThreatProviderStatus(): ThreatProviderStatus[] {
  loadServerEnv();
  return THREAT_PROVIDERS.map((p) => {
    const until = cooldownUntil.get(p.id) ?? 0;
    return {
      provider: p.id,
      name: p.name,
      configured: isConfigured(p),
      hasKey: keyFor(p).length > 0,
      keyName: p.keyName,
      supports: p.supports,
      retryAt: until > Date.now() ? new Date(until).toISOString() : undefined,
    };
  });
}

function fromCache(p: ThreatProvider, indicator: string, type: IndicatorType): ThreatProviderResult | null {
  const entry = memory.get(cacheKey(p.id, indicator));
  if (!entry) return null;
  return {
    provider: p.id,
    name: p.name,
    status: 'ok',
    ...entry.finding,
    checkedAt: entry.checkedAt,
    cached: true,
    stale: !isFresh(entry),
    link: p.link(indicator, type),
  };
}

async function askProvider(p: ThreatProvider, indicator: string, type: IndicatorType): Promise<ThreatProviderResult> {
  const base = { provider: p.id, name: p.name, facts: [], cached: false, link: p.link(indicator, type) };
  if (!p.supports.includes(type)) {
    return { ...base, status: 'not_supported', summary: `${p.name} covers IP addresses only.` };
  }
  const known = fromCache(p, indicator, type);
  if (known && !known.stale) return known;

  // An old answer is still useful when a new one cannot be had, as long as it says so.
  const without = (status: ThreatProviderResult['status'], reason: string, retryAt?: string): ThreatProviderResult =>
    known ? { ...known, error: `${reason} Showing the last known answer.`, retryAt } : { ...base, status, summary: reason, retryAt };

  if (!isConfigured(p)) return without('not_configured', `Not checked: ${p.keyName} is not set.`);
  const until = cooldownUntil.get(p.id) ?? 0;
  if (until > Date.now()) {
    return without('rate_limited', `Not checked: ${p.name} request limit reached.`, new Date(until).toISOString());
  }

  try {
    const finding = await p.lookup(indicator, type, keyFor(p));
    const checkedAt = new Date().toISOString();
    await saveCached(indicator, type, p.id, { finding, checkedAt });
    return { ...base, status: 'ok', ...finding, checkedAt };
  } catch (err) {
    if (!(err instanceof ProviderError)) throw err;
    let retryAt: string | undefined;
    if (err.status === 'rate_limited') {
      const next = Date.now() + (err.retryAfterMs ?? 0);
      cooldownUntil.set(p.id, next);
      retryAt = new Date(next).toISOString();
    }
    return without(err.status, `Not checked: ${err.message}`, retryAt);
  }
}

const RANK: Record<ThreatVerdict, number> = { malicious: 4, suspicious: 3, not_flagged: 2, no_data: 1 };

/** The most serious answer wins. Scores are never averaged: the sources measure different things. */
export function summarize(indicator: string, type: IndicatorType, providers: ThreatProviderResult[]): ThreatReport {
  const possible = THREAT_PROVIDERS.filter((p) => p.supports.includes(type)).length;
  const answered = providers.filter((p) => p.status === 'ok' && p.verdict);
  const top = [...answered].sort((a, b) => RANK[b.verdict!] - RANK[a.verdict!])[0];
  const coverage = `${answered.length} of ${possible} sources answered.`;
  if (!top) {
    return { indicator, type, verdict: 'unknown', reason: `No source answered, so nothing is known either way.`, providers };
  }
  const agreeing = answered.filter((p) => p.verdict === top.verdict).map((p) => p.name).join(', ');
  const text: Record<ThreatVerdict, string> = {
    malicious: `Reported as malicious by ${agreeing}.`,
    suspicious: `Worth a closer look, according to ${agreeing}. This is not proof of an attack.`,
    not_flagged: `Not flagged by ${agreeing}. This does not prove it is safe.`,
    no_data: `${agreeing} had nothing on it. This does not prove it is safe.`,
  };
  return { indicator, type, verdict: top.verdict!, reason: `${text[top.verdict!]} ${coverage}`, providers };
}

/** Asks every source about one public indicator. Runs only when an analyst requests it. */
export async function lookupIndicator(indicator: string, type: IndicatorType) {
  loadServerEnv();
  await loadCached([indicator]);
  const providers = await Promise.all(
    THREAT_PROVIDERS.map((p) => {
      const key = cacheKey(p.id, indicator);
      const running = inFlight.get(key);
      if (running) return running;
      const request = askProvider(p, indicator, type).finally(() => inFlight.delete(key));
      inFlight.set(key, request);
      return request;
    })
  );
  return { report: summarize(indicator, type, providers), cache: cacheStatus };
}

const SEVERITY_RANK: Record<SeverityLevel, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

/** Public addresses and domains in stored Suricata records, with saved answers. Contacts no outside source. */
export async function listObservedIndicators(): Promise<{ indicators: ObservedIndicator[]; cache: ThreatCacheStatus }> {
  loadServerEnv();
  const { readClient: db } = getSupabaseClients();
  if (!db) throw new Error('Supabase is not configured.');

  const [alerts, flows, names] = await Promise.all([
    db
      .from('anomalies')
      .select('ip,asset,severity,observed_at')
      .eq('source_type', 'suricata_eve')
      .order('observed_at', { ascending: false })
      .limit(1000),
    db
      .from('network_flows')
      .select('source_ip,dest_ip,recorded_at')
      .eq('source_type', 'suricata_eve')
      .order('recorded_at', { ascending: false })
      .limit(1000),
    db
      .from('suricata_events')
      .select('raw_eve,event_timestamp')
      .eq('origin_type', 'suricata_eve')
      .in('event_type', ['dns', 'tls', 'http'])
      .order('event_timestamp', { ascending: false })
      .limit(500),
  ]);
  const failed = alerts.error || flows.error || names.error;
  if (failed) throw new Error(`Failed to read stored records: ${failed.message}`);

  const seen = new Map<string, ObservedIndicator>();
  const add = (value: unknown, at: string, kind: 'alertCount' | 'eventCount', severity?: SeverityLevel) => {
    const parsed = parseIndicator(value);
    if (!parsed.ok) return;
    const item: ObservedIndicator = seen.get(parsed.indicator) ?? {
      indicator: parsed.indicator,
      type: parsed.type,
      alertCount: 0,
      eventCount: 0,
      lastSeen: at,
      report: null,
    };
    item[kind] += 1;
    if (Date.parse(at) > Date.parse(item.lastSeen)) item.lastSeen = at;
    if (severity && (!item.maxSeverity || SEVERITY_RANK[severity] > SEVERITY_RANK[item.maxSeverity])) {
      item.maxSeverity = severity;
    }
    seen.set(parsed.indicator, item);
  };
  for (const row of alerts.data || []) {
    for (const value of new Set([row.ip, row.asset])) add(value, row.observed_at, 'alertCount', row.severity);
  }
  for (const row of flows.data || []) {
    for (const value of new Set([row.source_ip, row.dest_ip])) add(value, row.recorded_at, 'eventCount');
  }
  for (const row of names.data || []) {
    const eve = (row.raw_eve || {}) as Record<string, any>;
    for (const value of new Set([
      eve.dns?.rrname,
      eve.dns?.query?.[0]?.rrname,
      eve.tls?.sni,
      eve.http?.hostname,
    ])) {
      add(value, row.event_timestamp, 'eventCount');
    }
  }

  const indicators = [...seen.values()]
    .sort((a, b) => b.alertCount - a.alertCount || Date.parse(b.lastSeen) - Date.parse(a.lastSeen))
    .slice(0, MAX_OBSERVED);
  await loadCached(indicators.map((i) => i.indicator));
  for (const item of indicators) {
    const saved = THREAT_PROVIDERS.map((p) => fromCache(p, item.indicator, item.type)).filter((r) => r !== null);
    if (saved.length > 0) item.report = summarize(item.indicator, item.type, saved);
  }
  return { indicators, cache: cacheStatus };
}
