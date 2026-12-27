import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import type {
  CorrelatableEvent,
  CoverageItem,
  NormalizedSuricataEvent,
  SelfTestHit,
  SelfTestResult,
  SelfTestScenarioResult,
  SelfTestStatus,
} from '../types.ts';
import { createBeaconDetector } from './beaconDetector.ts';
import { createBehaviorDetector } from './behaviorDetector.ts';
import { mapEventToMitre, TECHNIQUES } from './mitre.ts';
import { normalizeSuricataEveRecord, suricataEventToCorrelatableAnomaly } from './suricataIngestor.ts';

const FOLDER = path.join(process.cwd(), 'server', 'selftest');
const RESULT_FILE = path.join(process.cwd(), 'data', 'self-test.json');
const TIMEOUT_MS = 180_000;
const POLL_S = 5; // how often the live collector reads new records

const RECORDED = 'Recorded attack from CIC-IDS2017, a public research dataset';
const MADE = 'Made for this test, with standard attack examples';

const SCENARIOS: Record<string, Pick<SelfTestScenarioResult, 'name' | 'description' | 'origin' | 'techniqueId'>> = {
  port_scan: {
    name: 'Port scan',
    description: 'An outside machine tries thousands of connections to find open services.',
    origin: RECORDED,
    techniqueId: 'T1595',
  },
  flood: {
    name: 'Website flood (DDoS)',
    description: 'A website is flooded with requests so that real visitors cannot reach it.',
    origin: RECORDED,
    techniqueId: 'T1499',
  },
  botnet: {
    name: 'Botnet check-in',
    description: 'Infected computers quietly contact their controller for orders.',
    origin: RECORDED,
    techniqueId: 'T1071',
  },
  web_attack: {
    name: 'Attack on a website',
    description: 'SQL injection, reading a system file and Log4Shell, one request each.',
    origin: MADE,
    techniqueId: 'T1190',
  },
  ssh_guessing: {
    name: 'Password guessing (SSH)',
    description: '30 login attempts on a server within one minute.',
    origin: MADE,
    techniqueId: 'T1110',
  },
  normal: {
    name: 'Normal office traffic',
    description: 'Two office computers browsing for two minutes. Nothing should be reported.',
    origin: 'Recorded normal traffic from CIC-IDS2017',
    techniqueId: null,
  },
};

const OUT_OF_SIGHT = [
  ['T1003', 'OS Credential Dumping', 'Credential Access'],
  ['T1053', 'Scheduled Task/Job', 'Persistence'],
  ['T1055', 'Process Injection', 'Privilege Escalation'],
  ['T1112', 'Modify Registry', 'Defense Evasion'],
  ['T1547', 'Boot or Logon Autostart Execution', 'Persistence'],
].map(([techniqueId, techniqueName, tactic]) => ({ techniqueId, techniqueName, tactic }));

interface Recording {
  slotSeconds: number;
  scenarios: Array<{ id: string; start: number; seconds: number; packets: number }>;
}

function readRecording(): Recording {
  return JSON.parse(fs.readFileSync(path.join(FOLDER, 'scenarios.json'), 'utf8'));
}

/** When a live sensor would have logged this connection: Suricata waits before it calls one finished. */
export function flowLoggedAt(ev: NormalizedSuricataEvent): number {
  const flow = ev.rawEve.flow as Record<string, unknown>;
  const end = Date.parse(String(flow.end)) / 1000;
  if (flow.reason === 'tcp_reuse') return end;
  const tcp = ev.proto === 'TCP';
  if (flow.state === 'established') return end + (tcp ? 600 : 300);
  return end + (tcp ? 60 : 30);
}

/** Suricata's own notes on odd packets. They also appear in normal traffic, so they are not detections. */
function isProtocolNote(ev: CorrelatableEvent): boolean {
  return /^SURICATA /.test(ev.event);
}

/** Judges the records of one run. Pure, so the same input always gives the same result. */
export function evaluate(records: Array<Record<string, unknown>>, recording: Recording): SelfTestScenarioResult[] {
  const events = records
    .map((raw) => normalizeSuricataEveRecord(raw, 'simulated'))
    .filter((e): e is NormalizedSuricataEvent => e !== null);

  return recording.scenarios.map((slot) => {
    const info = SCENARIOS[slot.id];
    const inSlot = (seconds: number) => seconds >= slot.start - 1 && seconds < slot.start + recording.slotSeconds - 1;
    const hits = new Map<string, SelfTestHit>();
    const add = (detector: SelfTestHit['detector'], alert: CorrelatableEvent, title: string, at: number) => {
      const seconds = Math.max(0, Math.round((at - slot.start) * 10) / 10);
      const key = `${detector}|${title}`;
      const hit = hits.get(key);
      if (hit) {
        hit.count += 1;
        hit.seconds = Math.min(hit.seconds, seconds);
      } else {
        const techniqueId = mapEventToMitre(alert)?.techniqueId ?? null;
        hits.set(key, { detector, title, seconds, count: 1, techniqueId });
      }
    };

    const queue: Array<{ at: number; ev: NormalizedSuricataEvent }> = [];
    for (const ev of events) {
      if (ev.eventType === 'flow') {
        const start = Date.parse(String((ev.rawEve.flow as Record<string, unknown>)?.start)) / 1000;
        if (inSlot(start)) queue.push({ at: flowLoggedAt(ev), ev });
        continue;
      }
      const at = Date.parse(ev.eventTimestamp) / 1000;
      if (!inSlot(at)) continue;
      if (['http', 'tls', 'dns'].includes(ev.eventType)) {
        queue.push({ at, ev });
        continue;
      }
      const alert = suricataEventToCorrelatableAnomaly(ev);
      if (alert && !isProtocolNote(alert)) add('suricata', alert, alert.event, at);
    }

    const raised = new Set<string>(); // the live system stores each of these alerts once
    // CyberOrbit's own detectors see records in the order and rhythm of the live collector.
    const detectors = [
      ['behavior_model', createBehaviorDetector()],
      ['check_in_timing', createBeaconDetector()],
    ] as const;
    queue.sort((a, b) => a.at - b.at);
    for (let i = 0; i < queue.length; ) {
      const readAt = queue[i].at + POLL_S;
      const batch: NormalizedSuricataEvent[] = [];
      while (i < queue.length && queue[i].at < readAt) batch.push(queue[i++].ev);
      for (const [detector, detect] of detectors) {
        for (const alert of detect(batch)) {
          if (raised.has(alert.id)) continue;
          raised.add(alert.id);
          add(detector, alert, alert.event, readAt);
        }
      }
    }

    const list = [...hits.values()].sort((a, b) => a.seconds - b.seconds);
    const found = list.length > 0;
    return {
      id: slot.id,
      ...info,
      outcome: info.techniqueId ? (found ? 'caught' : 'missed') : found ? 'false_alarm' : 'quiet',
      named: info.techniqueId !== null && list.some((h) => h.techniqueId === info.techniqueId),
      packets: slot.packets,
      seconds: slot.seconds,
      hits: list,
    };
  });
}

/** What is known about each technique. A test result always outweighs the mere existence of rules. */
export function buildCoverage(result: SelfTestResult | null): CoverageItem[] {
  if (!result) return [];
  return TECHNIQUES.map((t) => {
    const rules = result.rulesByTechnique[t.techniqueId] ?? 0;
    const tests = result.scenarios.filter((s) => s.techniqueId === t.techniqueId);
    const missed = tests.filter((s) => s.outcome === 'missed');
    if (missed.length > 0) {
      const names = missed.map((s) => s.name).join(', ');
      return { ...t, rules, state: 'missed', note: `Missed in the test: ${names}.${rules ? ` ${rules} rules exist, but none matched.` : ''}` };
    }
    if (tests.length > 0) {
      const names = tests.map((s) => s.name).join(', ');
      const label = tests.every((s) => s.named) ? '' : ' No alert named this exact technique.';
      return { ...t, rules, state: 'caught', note: `Caught in the test: ${names}. Other variants may still be missed.${label}` };
    }
    if (rules > 0) {
      return { ...t, rules, state: 'untested', note: `${rules} rule${rules === 1 ? '' : 's'} installed, never tested here.` };
    }
    return { ...t, rules, state: 'blind', note: 'No installed rule is tagged with this technique, and no test covers it.' };
  });
}

function distro(): string {
  return (process.env.SURICATA_WSL_DISTRO || '').trim();
}

function unavailableReason(): string | null {
  if (process.platform !== 'win32' || !distro()) {
    return 'The self-test needs the computer where Suricata runs in WSL (SURICATA_WSL_DISTRO).';
  }
  return fs.existsSync(path.join(FOLDER, 'attacks.pcap.xz')) ? null : 'The test recording server/selftest/attacks.pcap.xz is missing.';
}

/** Reads the output of run.sh. Exported for tests. */
export async function readRun(lines: AsyncIterable<string>) {
  const records: Array<Record<string, unknown>> = [];
  const rulesByTechnique: Record<string, number> = {};
  let suricataVersion = 'unknown';
  let activeRules = 0;
  let complete = false;
  for await (const line of lines) {
    if (line.startsWith('{')) records.push(JSON.parse(line));
    else if (line.startsWith('#version ')) suricataVersion = line.slice(9).trim();
    else if (line.startsWith('#rules ')) activeRules = Number(line.slice(7));
    else if (line.startsWith('#technique ')) {
      const [, id, count] = line.split(' ');
      rulesByTechnique[id] = Number(count);
    } else if (line.startsWith('#end')) complete = true;
  }
  // Without this check, a broken run would look like "every attack was missed".
  if (!complete || records.length === 0 || !(activeRules > 0)) {
    throw new Error('Suricata did not finish the test, so there is no result.');
  }
  return { records, rulesByTechnique, suricataVersion, activeRules };
}

async function run(): Promise<SelfTestResult> {
  const began = Date.now();
  const script = fs.readFileSync(path.join(FOLDER, 'run.sh'), 'utf8').replace(/\r/g, '');
  const child = spawn('wsl.exe', ['-d', distro(), '--cd', FOLDER, '--exec', 'bash', '-s'], {
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
  });
  const timer = setTimeout(() => child.kill(), TIMEOUT_MS);
  let problem = '';
  child.stderr.on('data', (d) => (problem = (problem + d).slice(-1000)));
  const exit = new Promise<number | null>((resolve, reject) => {
    child.on('error', reject);
    child.on('close', resolve);
  });
  child.stdin.on('error', () => undefined);
  child.stdin.end(script);
  try {
    const [output, code] = await Promise.all([
      readRun(readline.createInterface({ input: child.stdout })).catch((err: Error) => err),
      exit,
    ]);
    if (code !== 0) throw new Error(`Suricata could not run the test. ${problem.trim() || `Exit code ${code}.`}`);
    if (output instanceof Error) throw output;
    const { records, ...facts } = output;
    return { finishedAt: new Date().toISOString(), durationMs: Date.now() - began, ...facts, scenarios: evaluate(records, readRecording()) };
  } finally {
    clearTimeout(timer);
  }
}

let startedAt: string | null = null;
let lastError: string | null = null;
let lastResult: SelfTestResult | null | undefined;

function savedResult(): SelfTestResult | null {
  if (lastResult === undefined) {
    try {
      lastResult = JSON.parse(fs.readFileSync(RESULT_FILE, 'utf8')) as SelfTestResult;
    } catch {
      lastResult = null; // never run on this machine
    }
  }
  return lastResult;
}

/** Starts a run in the background. Results stay on this machine and never enter the alert tables. */
export function startSelfTest(): { started: boolean; reason?: string } {
  const reason = unavailableReason();
  if (reason) return { started: false, reason };
  if (startedAt) return { started: false, reason: 'A self-test is already running.' };
  startedAt = new Date().toISOString();
  lastError = null;
  run()
    .then((result) => {
      lastResult = result;
      fs.mkdirSync(path.dirname(RESULT_FILE), { recursive: true });
      fs.writeFileSync(RESULT_FILE, JSON.stringify(result, null, 1));
    })
    .catch((err: Error) => {
      lastError = err.message;
      console.error('[self-test]', err.message);
    })
    .finally(() => {
      startedAt = null;
    });
  return { started: true };
}

export async function getSelfTestStatus(): Promise<SelfTestStatus> {
  const reason = unavailableReason();
  const result = savedResult();
  return {
    available: reason === null,
    ...(reason ? { reason } : {}),
    running: startedAt !== null,
    startedAt,
    error: lastError,
    result,
    coverage: buildCoverage(result),
    outOfSight: OUT_OF_SIGHT,
  };
}
