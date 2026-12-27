import type { CorrelatableEvent, MitreMapping } from '../types.ts';

/** Rough attack order, used only to judge whether one event could lead to another. */
const TACTIC_STAGE: Record<string, number> = {
  Reconnaissance: 1,
  'Resource Development': 1,
  'Initial Access': 2,
  Execution: 3,
  Persistence: 3,
  'Privilege Escalation': 3,
  'Defense Evasion': 3,
  'Credential Access': 4,
  Discovery: 4,
  'Lateral Movement': 5,
  Collection: 6,
  'Command and Control': 6,
  Exfiltration: 7,
  Impact: 8,
};

export function tacticStage(tactic: string): number | null {
  return TACTIC_STAGE[tactic] ?? null;
}

function normalizeTactic(raw: string): string {
  const words = raw.replace(/_/g, ' ').trim().toLowerCase();
  return Object.keys(TACTIC_STAGE).find((t) => t.toLowerCase() === words) || raw.replace(/_/g, ' ').trim();
}

function firstText(value: unknown): string | undefined {
  const item = Array.isArray(value) ? value[0] : value;
  return typeof item === 'string' && item.trim() ? item.trim() : undefined;
}

/** Reads the ATT&CK tags that rule authors attach to a signature (alert.metadata in EVE JSON). */
export function mitreFromRuleMetadata(rawEve: Record<string, unknown> | undefined): MitreMapping | undefined {
  const alert = rawEve?.alert as Record<string, unknown> | undefined;
  const metadata = alert?.metadata as Record<string, unknown> | undefined;
  const techniqueId = firstText(metadata?.mitre_technique_id);
  const tactic = firstText(metadata?.mitre_tactic_name);
  if (!techniqueId || !/^T\d{4}(\.\d{3})?$/.test(techniqueId) || !tactic) return undefined;
  return {
    techniqueId,
    techniqueName: (firstText(metadata?.mitre_technique_name) || techniqueId).replace(/_/g, ' '),
    tactic: normalizeTactic(tactic),
    basis: 'rule_metadata',
    evidence: `Tagged by the author of the Suricata rule${alert?.signature_id ? ` (SID ${alert.signature_id})` : ''}`,
  };
}

function isPrivateIp(ip: string): boolean {
  return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|f[cd][0-9a-f]{2}:|fe80:)/i.test(ip);
}

type Technique = Pick<MitreMapping, 'techniqueId' | 'techniqueName' | 'tactic'>;

// Whole phrases only. A phrase belongs here only if it names the behaviour itself.
const PHRASES: Array<{ pattern: RegExp; technique: (ev: CorrelatableEvent) => Technique }> = [
  {
    pattern: /\b(brute[ -]?force|credential stuffing|password spray(ing)?)\b/i,
    technique: () => ({ techniqueId: 'T1110', techniqueName: 'Brute Force', tactic: 'Credential Access' }),
  },
  {
    pattern: /\b(cnc|c2|command[ -]and[ -]control|beacon(ing)?)\b/i,
    technique: () => ({
      techniqueId: 'T1071',
      techniqueName: 'Application Layer Protocol',
      tactic: 'Command and Control',
    }),
  },
  {
    pattern: /\b(sql injection|sqli|union select|remote code execution|rce|(remote )?command injection|(directory|path) traversal|(local|remote) file inclusion)\b/i,
    technique: () => ({
      techniqueId: 'T1190',
      techniqueName: 'Exploit Public-Facing Application',
      tactic: 'Initial Access',
    }),
  },
  {
    pattern: /\b(ddos|(syn|udp|icmp|http) flood|amplification attack|reflection (attack|volumetric))\b/i,
    technique: () => ({
      techniqueId: 'T1498',
      techniqueName: 'Network Denial of Service',
      tactic: 'Impact',
    }),
  },
  {
    pattern: /\b((port|syn|network|vulnerability|nmap|potential \w+) scan(ning|ner)?|portscan|nmap|masscan|zmap)\b/i,
    // Scanning from inside the network means the scanner already has a foothold.
    technique: (ev) =>
      isPrivateIp(ev.ip)
        ? { techniqueId: 'T1046', techniqueName: 'Network Service Discovery', tactic: 'Discovery' }
        : { techniqueId: 'T1595', techniqueName: 'Active Scanning', tactic: 'Reconnaissance' },
  },
  {
    pattern: /\b(impossible travel|unusual geo velocity)\b/i,
    technique: () => ({ techniqueId: 'T1078', techniqueName: 'Valid Accounts', tactic: 'Initial Access' }),
  },
];

const cache = new WeakMap<CorrelatableEvent, MitreMapping | null>();

/** Returns null when nothing in the event supports a technique. Never guesses. */
export function mapEventToMitre(ev: CorrelatableEvent): MitreMapping | null {
  const cached = cache.get(ev);
  if (cached !== undefined) return cached;

  let mapping: MitreMapping | null = ev.ruleMitre ?? null;
  if (!mapping) {
    // Payload text is attacker-controlled, so only the detection's own wording is used.
    const text = [ev.event, ev.attackVector, ev.category].filter(Boolean).join(' | ');
    for (const { pattern, technique } of PHRASES) {
      const match = pattern.exec(text);
      if (match) {
        mapping = { ...technique(ev), basis: 'phrase', evidence: `Alert text contains "${match[0]}"` };
        break;
      }
    }
  }
  cache.set(ev, mapping);
  return mapping;
}
