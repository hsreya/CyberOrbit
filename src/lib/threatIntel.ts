import type { ObservedIndicator, ThreatCacheStatus, ThreatReport } from '../types';
import { apiPost } from './api';

export const VERDICT_LABEL: Record<ThreatReport['verdict'], string> = {
  malicious: 'Reported malicious',
  suspicious: 'Suspicious',
  not_flagged: 'Not flagged',
  no_data: 'No data',
  unknown: 'Not known',
};

export const VERDICT_STYLE: Record<ThreatReport['verdict'], string> = {
  malicious: 'bg-[#fde8e8] text-[#b33636]',
  suspicious: 'bg-[#fdf3e1] text-[#8a5f0f]',
  not_flagged: 'bg-[#e3f2fd] text-[#1565a8]',
  no_data: 'bg-[#dce3e0] text-[#334d4a]',
  unknown: 'bg-[#dce3e0] text-[#334d4a]',
};

export type LookupReply =
  | { report: ThreatReport; cache: ThreatCacheStatus; error?: undefined }
  | { report?: undefined; error: string };

export async function lookupThreat(indicator: string): Promise<LookupReply> {
  try {
    const res = await apiPost('/api/threat-intel/lookup', { indicator });
    const data = await res.json();
    if (res.ok) return data;
    return { error: data.error || 'The lookup failed.' };
  } catch {
    return { error: 'The lookup failed: server not reachable.' };
  }
}

/** STIX 2.1 bundle of the listed indicators that at least one source flagged. */
export function toStixBundle(items: ObservedIndicator[]) {
  const now = new Date().toISOString();
  const objects = items
    .filter((i) => i.report?.verdict === 'malicious' || i.report?.verdict === 'suspicious')
    .map((i) => {
      const kind = i.type === 'domain' ? 'domain-name' : i.indicator.includes(':') ? 'ipv6-addr' : 'ipv4-addr';
      return {
        type: 'indicator',
        spec_version: '2.1',
        id: `indicator--${crypto.randomUUID()}`,
        created: now,
        modified: now,
        name: i.indicator,
        description: i.report!.reason,
        indicator_types: [i.report!.verdict === 'malicious' ? 'malicious-activity' : 'anomalous-activity'],
        pattern: `[${kind}:value = '${i.indicator}']`,
        pattern_type: 'stix',
        valid_from: now,
      };
    });
  return { type: 'bundle', id: `bundle--${crypto.randomUUID()}`, objects };
}
