import { spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import net from 'node:net';
import path from 'node:path';
import readline from 'node:readline';
import { formatSupabaseError, getSupabaseClients, missingWriteClientStatus } from '../db/supabaseAdmin.ts';
import type { CorrelatableEvent, HoneypotStatus, SeverityLevel } from '../types.ts';
import { correlateIntoIncidents } from './incidentStore.ts';
import { alertRow } from './suricataIngestor.ts';

/**
 * Runs the decoys of server/honeypot/decoy.py in Ubuntu (WSL) and turns their findings into alerts.
 * The decoys talk to strangers, so they run in a sandbox, and this side checks and limits all they report.
 * They start only when an analyst asks for it, and end when this server ends.
 */
const FOLDER = path.join(process.cwd(), 'server', 'honeypot');
const MIGRATION = 'supabase/migrations/008_honeypot.sql';
const START_TIMEOUT_MS = 30_000;
const RETRY_MS = 10_000;
const WINDOW_MS = 10 * 60_000;
const MAX_ALERTS_PER_WINDOW = 30;

// No files except Ubuntu's programs (read-only), no environment, no other processes, no rights.
const SANDBOX = [
  'bwrap', '--unshare-all', '--share-net', '--die-with-parent', '--new-session', '--cap-drop', 'ALL', '--clearenv',
  '--uid', '65534', '--gid', '65534',
  '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64',
  '--proc', '/proc', '--dev', '/dev', '--ro-bind', 'decoy.py', '/decoy.py',
  '/usr/bin/python3', '-I', '-S', '/decoy.py',
];

const DECOYS: Record<string, { name: string; port: number }> = {
  telnet: { name: 'fake remote login', port: 2323 },
  web: { name: 'fake admin page', port: 8080 },
};

const FINDINGS: Record<string, { severity: SeverityLevel; title: (decoy: string) => string; what: string }> = {
  visit: { severity: 'MEDIUM', title: (d) => `Honeypot visited: ${d}`, what: 'connected to' },
  login: { severity: 'HIGH', title: (d) => `Honeypot login attempt: ${d}`, what: 'tried to log in to' },
  guessing: { severity: 'HIGH', title: (d) => `Honeypot brute force: ${d}`, what: 'tried at least 5 logins within 10 minutes on' },
};

const distro = () => (process.env.SURICATA_WSL_DISTRO || '').trim();

type Launcher = () => Promise<ChildProcess>;
let testLauncher: Launcher | null = null;

let child: ChildProcess | null = null;
let state: HoneypotStatus['state'] = 'off';
let address: string | null = null;
let startedAt: string | null = null;
let visits = 0;
let alertsSaved = 0;
let alertsSkipped = 0;
let lastFinding: HoneypotStatus['lastFinding'] = null;
let problem: string | null = null;
let saveProblem: string | null = null;
let waiting: CorrelatableEvent[] = [];
let recent: number[] = [];

function unavailableReason(): string | null {
  if (testLauncher) return null;
  if (process.env.CYBERORBIT_TEST === '1' || process.platform !== 'win32' || !distro()) {
    return 'The honeypot only works where CyberOrbit runs next to Ubuntu in WSL (SURICATA_WSL_DISTRO).';
  }
  return null;
}

/** With "mirrored" networking, Ubuntu shares the address of Windows, and the whole local network could reach the decoys. */
async function networkingMode(): Promise<string> {
  return new Promise((resolve, reject) => {
    const p = spawn('wsl.exe', ['-d', distro(), '--exec', 'wslinfo', '--networking-mode'], { stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true });
    const timer = setTimeout(() => p.kill(), START_TIMEOUT_MS);
    let out = '';
    p.stdout.on('data', (d) => (out += d));
    p.on('error', reject);
    p.on('close', () => {
      clearTimeout(timer);
      resolve(out.trim());
    });
  });
}

export const launchInUbuntu: Launcher = async () => {
  const mode = await networkingMode();
  if (mode !== 'nat') {
    throw new Error(`Ubuntu's network mode is "${mode || 'unknown'}". The honeypot only starts in the private mode "nat".`);
  }
  // No shell is involved.
  return spawn('wsl.exe', ['-d', distro(), '--cd', FOLDER, '--exec', ...SANDBOX], { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
};

export async function startHoneypot(): Promise<{ started: boolean; reason?: string }> {
  const reason = unavailableReason();
  if (reason) return { started: false, reason };
  if (state !== 'off') return { started: false, reason: 'The honeypot is already on or changing.' };
  state = 'starting';
  problem = null;
  let mine: ChildProcess | null = null;
  try {
    mine = await (testLauncher ?? launchInUbuntu)();
    child = mine;
    await untilReady(mine);
    if (child !== mine) throw new Error('The honeypot ended right after its start.');
    state = 'on';
    startedAt = new Date().toISOString();
    return { started: true };
  } catch (err) {
    problem = (err as Error).message;
    if (mine) end(mine);
    child = null;
    state = 'off';
    address = null;
    return { started: false, reason: problem };
  }
}

function untilReady(p: ChildProcess): Promise<void> {
  visits = alertsSaved = alertsSkipped = 0;
  lastFinding = null;
  let errors = '';
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('The honeypot did not start in time.')), START_TIMEOUT_MS);
    p.stdin!.on('error', () => undefined);
    p.stderr!.on('data', (d) => (errors = (errors + d).slice(-300)));
    p.on('error', reject);
    p.on('close', () => {
      clearTimeout(timer);
      reject(new Error(/bwrap/.test(errors) ? 'The sandbox (bwrap) in Ubuntu could not start, so the honeypot stayed off.' : 'The honeypot ended by itself.'));
      if (child !== p) return;
      child = null;
      if (state === 'on') problem = 'The honeypot ended by itself. Start it again if you need it.';
      if (state !== 'starting') state = 'off';
      address = null;
    });
    readline.createInterface({ input: p.stdout! }).on('line', (line) => {
      if (child !== p) return;
      const message = readLine(line);
      if (message?.type === 'ready' && net.isIPv4(String(message.address))) {
        clearTimeout(timer);
        address = String(message.address);
        resolve();
      } else if (message?.type === 'error') {
        reject(new Error(String(message.message).slice(0, 200)));
      } else if (message?.type === 'visits' && Number.isSafeInteger(message.total)) {
        visits = message.total as number;
      } else if (message?.type === 'finding') {
        accept(message);
      }
    });
  });
}

function readLine(line: string): Record<string, unknown> | null {
  try {
    const value = JSON.parse(line.slice(0, 1000));
    return value && typeof value === 'object' ? value : null;
  } catch {
    return null;
  }
}

function accept(message: Record<string, unknown>) {
  const kind = String(message.kind);
  const decoyId = String(message.decoy);
  const visitor = String(message.address);
  if (!Object.hasOwn(FINDINGS, kind) || !Object.hasOwn(DECOYS, decoyId) || !net.isIP(visitor) || !address) return;
  const finding = FINDINGS[kind];
  const decoy = DECOYS[decoyId];
  const observedAtIso = new Date().toISOString();
  const event = finding.title(decoy.name);
  lastFinding = { at: observedAtIso, address: visitor, event };

  const now = Date.now();
  recent = recent.filter((t) => now - t < WINDOW_MS);
  if (recent.length >= MAX_ALERTS_PER_WINDOW) {
    alertsSkipped += 1;
    return;
  }
  recent.push(now);
  waiting.push({
    id: `hny-${crypto.createHash('sha256').update(`${kind}|${decoyId}|${visitor}|${observedAtIso}`).digest('hex').slice(0, 16)}`,
    severity: finding.severity,
    event,
    ip: visitor,
    destIp: address,
    destPort: decoy.port,
    asset: address,
    timestamp: observedAtIso.slice(11, 19),
    observedAtIso,
    status: 'UNREVIEWED',
    confidence: null, // an observation, not a probability
    payloadSnippet: `${visitor} ${finding.what} the ${decoy.name} on port ${decoy.port}. Nobody needs this service, so find out who or what did this. It is suspicious, not proof of an attack: a curious colleague or your own test looks the same.`,
    geoOrigin: 'Unknown',
    attackVector: 'Honeypot',
    sourceType: 'honeypot',
    proto: 'TCP',
    category: 'Honeypot',
  });
  void saveWaiting();
}

let saving = false;
let retryTimer: NodeJS.Timeout | null = null;

/** Stores the alerts and adds them to incidents. What could not be saved is kept and tried again. */
async function saveWaiting(): Promise<void> {
  if (saving || waiting.length === 0) return;
  saving = true;
  const batch = [...waiting];
  try {
    const { writeClient } = getSupabaseClients();
    if (!writeClient) throw new Error(missingWriteClientStatus().error);
    const { error } = await writeClient.from('anomalies').upsert(batch.map((a) => alertRow(a, null)), { onConflict: 'id', ignoreDuplicates: true });
    if (error?.code === '23514') throw new Error(`The database does not accept honeypot alerts yet. Run ${MIGRATION} in the Supabase SQL Editor.`);
    if (error) throw new Error(formatSupabaseError(error, 'Failed to save honeypot alerts').error);
    const { persistence } = await correlateIntoIncidents(batch);
    if (!persistence.persisted) throw new Error(persistence.error);
    waiting = waiting.filter((a) => !batch.includes(a));
    alertsSaved += batch.length;
    saveProblem = null;
  } catch (err) {
    saveProblem = (err as Error).message || 'The alerts could not be saved.';
    console.error('[honeypot]', saveProblem);
  } finally {
    saving = false;
  }
  if (saveProblem && !retryTimer) {
    retryTimer = setTimeout(() => {
      retryTimer = null;
      void saveWaiting();
    }, RETRY_MS);
    retryTimer.unref();
  } else if (!saveProblem && waiting.length > 0) await saveWaiting();
}

/** The decoys end when their input closes. Killing wsl.exe is only the fallback. */
function end(p: ChildProcess): Promise<void> {
  if (p.exitCode !== null || p.signalCode !== null) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(() => p.kill(), 5000);
    p.once('close', () => {
      clearTimeout(timer);
      resolve();
    });
    p.stdin?.end();
  });
}

export async function stopHoneypot(): Promise<{ stopped: boolean; reason?: string }> {
  if (state !== 'on' || !child) return { stopped: false, reason: 'The honeypot is not on.' };
  state = 'stopping';
  await end(child);
  child = null;
  state = 'off';
  address = null;
  return { stopped: true };
}

export function getHoneypotStatus(): HoneypotStatus {
  const reason = unavailableReason();
  return {
    available: reason === null,
    reason,
    state,
    startedAt: state === 'on' ? startedAt : null,
    address,
    decoys: Object.entries(DECOYS).map(([id, d]) => ({ id, ...d })),
    visits,
    alertsSaved,
    alertsWaiting: waiting.length,
    alertsSkipped,
    lastFinding,
    error: problem,
    saveError: saveProblem,
  };
}

export function setHoneypotForTest(launcher: Launcher | null) {
  testLauncher = launcher;
  child = null;
  state = 'off';
  address = startedAt = lastFinding = problem = saveProblem = null;
  visits = alertsSaved = alertsSkipped = 0;
  waiting = [];
  recent = [];
  if (retryTimer) clearTimeout(retryTimer);
  retryTimer = null;
}

/** Only for tests: tries to save the waiting alerts now instead of after the pause. */
export const saveWaitingForTest = saveWaiting;
