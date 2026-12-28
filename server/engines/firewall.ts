import { spawn } from 'node:child_process';
import type { FirewallBlock, FirewallStatus } from '../types.ts';

/**
 * Real blocking, inside Ubuntu (WSL) only. This file can start one fixed program and nothing else: the
 * helper that server/firewall/setup.sh installed. The helper checks every request again by itself.
 */
const HELPER = '/usr/local/sbin/cyberorbit-firewall';
const TIMEOUT_MS = 15_000;
const SETUP = 'Real blocking is not set up. Run server/firewall/setup.sh once in Ubuntu.';

/** The helper answered and changed nothing. Any other error leaves open whether a change was made. */
export class FirewallRefused extends Error {}

type Runner = (args: string[]) => Promise<{ stdout: string; stderr: string }>;
let testRunner: Runner | null = null;
export function setFirewallForTest(runner: Runner | null) {
  testRunner = runner;
}

const distro = () => (process.env.SURICATA_WSL_DISTRO || '').trim();

const runInUbuntu: Runner = (args) =>
  new Promise((resolve, reject) => {
    // No shell is involved, so an argument can never become a command.
    const child = spawn('wsl.exe', ['-d', distro(), '--exec', 'sudo', '-n', HELPER, ...args], {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    const timer = setTimeout(() => child.kill(), TIMEOUT_MS);
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d));
    child.stderr.on('data', (d) => (stderr += d));
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', () => {
      clearTimeout(timer);
      resolve({ stdout, stderr });
    });
  });

async function helper(...args: string[]): Promise<FirewallBlock[]> {
  let runner = testRunner;
  if (!runner) {
    if (process.env.CYBERORBIT_TEST === '1' || process.platform !== 'win32' || !distro()) {
      throw new Error('Real blocking only works where CyberOrbit runs next to Ubuntu in WSL.');
    }
    runner = runInUbuntu;
  }
  const { stdout, stderr } = await runner(args);
  let answer: { ok: boolean; error?: string; blocks?: FirewallBlock[] };
  try {
    answer = JSON.parse(stdout);
  } catch {
    if (/password|authentication|not found|not allowed|no such file/i.test(stderr)) throw new Error(SETUP);
    throw new Error('The firewall in Ubuntu did not answer.');
  }
  if (!answer.ok || !Array.isArray(answer.blocks)) {
    throw new FirewallRefused(answer.error || 'The firewall refused the request.');
  }
  return answer.blocks;
}

/** What is blocked right now, read from the firewall itself and never from our own records. */
export async function getFirewallStatus(): Promise<FirewallStatus> {
  try {
    return { ready: true, reason: null, blocks: await helper('list') };
  } catch (err) {
    return { ready: false, reason: (err as Error).message, blocks: [] };
  }
}

export const blockAddress = (address: string, seconds: number) => helper('block', address, String(seconds));
export const unblockAddress = (address: string) => helper('unblock', address);
export const unblockEverything = () => helper('clear');
