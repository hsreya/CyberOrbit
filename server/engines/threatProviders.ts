import type { IndicatorType, ThreatFact, ThreatProviderId, ThreatVerdict } from '../types.ts';

const TIMEOUT_MS = 8000;
// OTX needs 10 to 12 seconds for heavily reported addresses, which are the ones that matter most.
const OTX_TIMEOUT_MS = 25_000;
const DEFAULT_COOLDOWN_MS = 60_000;
const MAX_COOLDOWN_MS = 24 * 60 * 60_000;

export interface ProviderFinding {
  verdict: ThreatVerdict;
  summary: string;
  facts: ThreatFact[];
}

export class ProviderError extends Error {
  constructor(
    readonly status: 'rate_limited' | 'auth_error' | 'unavailable',
    message: string,
    readonly retryAfterMs?: number
  ) {
    super(message);
  }
}

export interface ThreatProvider {
  id: ThreatProviderId;
  name: string;
  keyName: string;
  /** False when the provider also answers without a key. */
  keyRequired: boolean;
  supports: IndicatorType[];
  link: (indicator: string, type: IndicatorType) => string;
  lookup: (indicator: string, type: IndicatorType, key: string) => Promise<ProviderFinding>;
}

type Json = Record<string, any>;

/** Error text is written here, never copied from the request, so a key cannot leak into it. */
async function getJson(
  name: string,
  url: string,
  headers: Record<string, string>,
  timeoutMs = TIMEOUT_MS
): Promise<Json | null> {
  let res: Response;
  try {
    res = await fetch(url, {
      headers: { Accept: 'application/json', ...headers },
      redirect: 'error', // never forward a key to another host
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    const timedOut = err instanceof Error && err.name === 'TimeoutError';
    throw new ProviderError('unavailable', timedOut ? `${name} did not answer in time.` : `${name} could not be reached.`);
  }
  if (res.status === 404) return null;
  if (res.status === 401 || res.status === 403) {
    throw new ProviderError('auth_error', `${name} refused the API key.`);
  }
  if (res.status === 429) {
    const header = Number(res.headers.get('retry-after'));
    const wait = header > 0 ? header * 1000 : DEFAULT_COOLDOWN_MS;
    throw new ProviderError('rate_limited', `${name} request limit reached.`, Math.min(wait, MAX_COOLDOWN_MS));
  }
  if (!res.ok) throw new ProviderError('unavailable', `${name} returned an error (HTTP ${res.status}).`);
  try {
    const body = await res.json();
    if (body && typeof body === 'object') return body;
  } catch {
    // handled below
  }
  throw unexpected(name);
}

function unexpected(name: string) {
  return new ProviderError('unavailable', `${name} sent a reply CyberOrbit does not understand.`);
}

function count(name: string, value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) throw unexpected(name);
  return value;
}

function facts(entries: Array<[string, unknown]>): ThreatFact[] {
  return entries
    .filter(([, v]) => v !== null && v !== undefined && v !== '')
    .map(([label, v]) => ({ label, value: String(v).slice(0, 200) }));
}

const abuseIpDb: ThreatProvider = {
  id: 'abuseipdb',
  name: 'AbuseIPDB',
  keyName: 'ABUSEIPDB_API_KEY',
  keyRequired: true,
  supports: ['ip'],
  link: (ip) => `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`,
  async lookup(ip, _type, key) {
    const url = `https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress=${encodeURIComponent(ip)}`;
    const data = (await getJson(this.name, url, { Key: key }))?.data as Json | undefined;
    if (!data) throw unexpected(this.name);
    const score = count(this.name, data.abuseConfidenceScore);
    const reports = count(this.name, data.totalReports);
    return {
      verdict: score >= 75 ? 'malicious' : score >= 25 ? 'suspicious' : 'not_flagged',
      summary: `Abuse confidence ${score}%, ${reports} report(s) in the last 90 days.`,
      facts: facts([
        ['Abuse confidence', `${score}%`],
        ['Reports (90 days)', reports],
        ['Last reported', data.lastReportedAt],
        ['Country', data.countryCode],
        ['Provider', data.isp],
        ['Usage', data.usageType],
        ['Tor exit node', data.isTor === true ? 'Yes' : undefined],
        ['Whitelisted', data.isWhitelisted === true ? 'Yes' : undefined],
      ]),
    };
  },
};

const virusTotal: ThreatProvider = {
  id: 'virustotal',
  name: 'VirusTotal',
  keyName: 'VIRUSTOTAL_API_KEY',
  keyRequired: true,
  supports: ['ip', 'domain'],
  link: (value, type) =>
    `https://www.virustotal.com/gui/${type === 'ip' ? 'ip-address' : 'domain'}/${encodeURIComponent(value)}`,
  async lookup(value, type, key) {
    const path = type === 'ip' ? 'ip_addresses' : 'domains';
    const body = await getJson(
      this.name,
      `https://www.virustotal.com/api/v3/${path}/${encodeURIComponent(value)}`,
      { 'x-apikey': key }
    );
    if (!body) return { verdict: 'no_data', summary: 'VirusTotal has no record of it.', facts: [] };
    const a = body.data?.attributes as Json | undefined;
    if (!a) throw unexpected(this.name);
    const stats = (a.last_analysis_stats || {}) as Json;
    const n = (field: string) => (stats[field] === undefined ? 0 : count(this.name, stats[field]));
    const malicious = n('malicious');
    const suspicious = n('suspicious');
    const total = malicious + suspicious + n('harmless') + n('undetected');
    return {
      verdict:
        total === 0
          ? 'no_data'
          : malicious >= 3
          ? 'malicious'
          : malicious + suspicious > 0
          ? 'suspicious'
          : 'not_flagged',
      summary:
        total === 0
          ? 'VirusTotal has a record but no scan results.'
          : `${malicious} of ${total} security vendors call it malicious, ${suspicious} suspicious.`,
      facts: facts([
        ['Vendors: malicious', total ? `${malicious} of ${total}` : undefined],
        ['Vendors: suspicious', total ? suspicious : undefined],
        [
          'Last scanned',
          typeof a.last_analysis_date === 'number'
            ? new Date(a.last_analysis_date * 1000).toISOString()
            : undefined,
        ],
        ['Community score', a.reputation],
        ['Country', a.country],
        ['Network owner', a.as_owner],
        ['Registrar', a.registrar],
      ]),
    };
  },
};

const otx: ThreatProvider = {
  id: 'otx',
  name: 'AlienVault OTX',
  keyName: 'OTX_API_KEY',
  keyRequired: false,
  supports: ['ip', 'domain'],
  link: (value, type) => `https://otx.alienvault.com/indicator/${type}/${encodeURIComponent(value)}`,
  async lookup(value, type, key) {
    // OTX files example.com under "domain" and www.example.com under "hostname". Longer names
    // can be either (example.co.uk), so both are asked.
    const kinds =
      type === 'ip'
        ? [value.includes(':') ? 'IPv6' : 'IPv4']
        : value.split('.').length > 2
        ? ['hostname', 'domain']
        : ['domain'];
    const replies = await Promise.all(
      kinds.map((kind) =>
        getJson(
          this.name,
          `https://otx.alienvault.com/api/v1/indicators/${kind}/${encodeURIComponent(value)}/general`,
          key ? { 'X-OTX-API-KEY': key } : {},
          OTX_TIMEOUT_MS
        )
      )
    );
    const known = replies.filter((r): r is Json => r !== null);
    if (known.length === 0) return { verdict: 'no_data', summary: 'OTX has no record of it.', facts: [] };
    const mentions = known.map((r) => count(this.name, r.pulse_info?.count));
    const pulses = Math.max(...mentions);
    const best = known[mentions.indexOf(pulses)];

    const notes: Json[] = Array.isArray(best.validation) ? best.validation : [];
    const trusted = notes.some((v) => v?.source === 'whitelist' || v?.source === 'false_positive');
    const names = ((best.pulse_info?.pulses as Json[]) || []).slice(0, 3).map((p) => p?.name).filter(Boolean);
    const shown = pulses >= 50 ? '50 or more' : String(pulses); // OTX stops counting at 50
    return {
      // Anyone can publish an OTX report, and popular sites are often listed in them.
      // A mention is a reason to look closer, never proof.
      verdict: pulses === 0 ? 'no_data' : trusted ? 'not_flagged' : 'suspicious',
      summary:
        pulses === 0
          ? 'Not mentioned in any OTX community report.'
          : `Mentioned in ${shown} community report(s)${trusted ? ', but OTX lists it as known good' : ''}.`,
      facts: facts([
        ['Community reports', shown],
        ['Recent reports', names.join('; ')],
        ['Notes', notes.map((v) => v?.message).filter(Boolean).join('; ')],
        ['Country', best.country_name],
        ['Network owner', best.asn],
      ]),
    };
  },
};

export const THREAT_PROVIDERS: ThreatProvider[] = [abuseIpDb, virusTotal, otx];
