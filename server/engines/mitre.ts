import net from 'node:net';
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

export function isPrivateIp(ip: string): boolean {
  return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|f[cd][0-9a-f]{2}:|fe80:)/i.test(ip);
}

/** An address on the internet: not ours, not local, not multicast. */
export function isPublicIp(ip: string): boolean {
  return net.isIP(ip) !== 0 && !isPrivateIp(ip) && !/^(0\.|127\.|169\.254\.|22[4-9]\.|2[345]\d\.|::1?$|ff)/i.test(ip);
}

type Technique = Pick<MitreMapping, 'techniqueId' | 'techniqueName' | 'tactic'>;

/** Techniques an analyst can choose: those that show up in network traffic. Most come from the tags in the installed Suricata rules. */
export const TECHNIQUES: Technique[] = [
  ['T1001', 'Data Obfuscation', 'Command and Control'],
  ['T1005', 'Data from Local System', 'Collection'],
  ['T1018', 'Remote System Discovery', 'Discovery'],
  ['T1021', 'Remote Services', 'Lateral Movement'],
  ['T1027', 'Obfuscated Files or Information', 'Defense Evasion'],
  ['T1036', 'Masquerading', 'Defense Evasion'],
  ['T1040', 'Network Sniffing', 'Credential Access'],
  ['T1041', 'Exfiltration Over C2 Channel', 'Exfiltration'],
  ['T1046', 'Network Service Discovery', 'Discovery'],
  ['T1048', 'Exfiltration Over Alternative Protocol', 'Exfiltration'],
  ['T1049', 'System Network Connections Discovery', 'Discovery'],
  ['T1059', 'Command and Scripting Interpreter', 'Execution'],
  ['T1071', 'Application Layer Protocol', 'Command and Control'],
  ['T1078', 'Valid Accounts', 'Initial Access'],
  ['T1082', 'System Information Discovery', 'Discovery'],
  ['T1083', 'File and Directory Discovery', 'Discovery'],
  ['T1090', 'Proxy', 'Command and Control'],
  ['T1095', 'Non-Application Layer Protocol', 'Command and Control'],
  ['T1102', 'Web Service', 'Command and Control'],
  ['T1105', 'Ingress Tool Transfer', 'Command and Control'],
  ['T1110', 'Brute Force', 'Credential Access'],
  ['T1114', 'Email Collection', 'Collection'],
  ['T1189', 'Drive-by Compromise', 'Initial Access'],
  ['T1190', 'Exploit Public-Facing Application', 'Initial Access'],
  ['T1203', 'Exploitation for Client Execution', 'Execution'],
  ['T1205', 'Traffic Signaling', 'Command and Control'],
  ['T1210', 'Exploitation of Remote Services', 'Lateral Movement'],
  ['T1219', 'Remote Access Software', 'Command and Control'],
  ['T1486', 'Data Encrypted for Impact', 'Impact'],
  ['T1496', 'Resource Hijacking', 'Impact'],
  ['T1498', 'Network Denial of Service', 'Impact'],
  ['T1499', 'Endpoint Denial of Service', 'Impact'],
  ['T1505', 'Server Software Component', 'Persistence'],
  ['T1552', 'Unsecured Credentials', 'Credential Access'],
  ['T1566', 'Phishing', 'Initial Access'],
  ['T1567', 'Exfiltration Over Web Service', 'Exfiltration'],
  ['T1568', 'Dynamic Resolution', 'Command and Control'],
  ['T1570', 'Lateral Tool Transfer', 'Lateral Movement'],
  ['T1572', 'Protocol Tunneling', 'Command and Control'],
  ['T1573', 'Encrypted Channel', 'Command and Control'],
  ['T1590', 'Gather Victim Network Information', 'Reconnaissance'],
  ['T1595', 'Active Scanning', 'Reconnaissance'],
  // Can show up in network traffic, but no installed rule was tagged with them when this list was made.
  ['T1008', 'Fallback Channels', 'Command and Control'],
  ['T1020', 'Automated Exfiltration', 'Exfiltration'],
  ['T1029', 'Scheduled Transfer', 'Exfiltration'],
  ['T1030', 'Data Transfer Size Limits', 'Exfiltration'],
  ['T1039', 'Data from Network Shared Drive', 'Collection'],
  ['T1104', 'Multi-Stage Channels', 'Command and Control'],
  ['T1132', 'Data Encoding', 'Command and Control'],
  ['T1133', 'External Remote Services', 'Initial Access'],
  ['T1135', 'Network Share Discovery', 'Discovery'],
  ['T1187', 'Forced Authentication', 'Credential Access'],
  ['T1199', 'Trusted Relationship', 'Initial Access'],
  ['T1557', 'Adversary-in-the-Middle', 'Credential Access'],
  ['T1571', 'Non-Standard Port', 'Command and Control'],
].map(([techniqueId, techniqueName, tactic]) => ({ techniqueId, techniqueName, tactic }));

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
