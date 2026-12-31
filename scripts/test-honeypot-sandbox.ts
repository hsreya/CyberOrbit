/**
 * Starts the real decoys in Ubuntu and attacks them. Alerts go to an in-memory database, never to Supabase.
 * The visits start inside Ubuntu (honeypot-visitor.py). From Windows, the real Suricata would report them as attacks.
 */
import './test-env.ts';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import path from 'node:path';
import readline from 'node:readline';
import { setSupabaseClientsForTest } from '../server/db/supabaseAdmin.ts';
import { getHoneypotStatus, launchInUbuntu, setHoneypotForTest, startHoneypot, stopHoneypot } from '../server/engines/honeypot.ts';
import { FakeSupabase } from './fake-supabase.ts';

const distro = process.argv[2] || 'Ubuntu';
process.env.SURICATA_WSL_DISTRO = distro;
const SECRET = 'S3cret-typed-by-a-visitor';
const ubuntu = (command: string) => execFileSync('wsl.exe', ['-d', distro, '--exec', 'bash', '-c', command], { encoding: 'utf8' }).trim();
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
const running = () => ubuntu('pgrep -fc "^/usr/bin/python3 -I -S /decoy.py" || true');

type Answer = { id: number; got: string; ended: boolean };
const visitor = spawn('wsl.exe', ['-d', distro, '--cd', path.resolve('scripts'), '--exec', 'python3', '-I', 'honeypot-visitor.py'], { stdio: ['pipe', 'pipe', 'inherit'] });
const open = new Map<number, (a: Answer) => void>();
readline.createInterface({ input: visitor.stdout }).on('line', (line) => {
  const answer = JSON.parse(line) as Answer;
  open.get(answer.id)?.(answer);
});
let jobs = 0;
/** Sends text step by step and waits until the decoy hangs up or stays silent for `patience` seconds. */
function visit(host: string, port: number, sends: string[], pause = 0.1, patience = 8): Promise<Answer> {
  return new Promise((resolve) => {
    const id = (jobs += 1);
    open.set(id, resolve);
    visitor.stdin.write(JSON.stringify({ id, host, port, sends, pause, patience }) + '\n');
  });
}
const talk = async (...args: Parameters<typeof visit>) => (await visit(...args)).got;
const get = (path: string) => `GET ${path} HTTP/1.1\r\nHost: x\r\n\r\n`;

const db = new FakeSupabase();
setSupabaseClientsForTest(db.client);
setHoneypotForTest(launchInUbuntu);
let step = 'before the start';
const passed = (name: string) => {
  console.log(`PASS ${name}`);
  step = `after "${name}"`;
};
const events = () => db.rows('anomalies').map((a) => a.event).sort();

try {
  assert.equal(running(), '0', 'The honeypot is already running. Stop it in the dashboard first.');
  const started = await startHoneypot();
  assert.deepEqual(started, { started: true });
  const host = getHoneypotStatus().address!;
  assert.notEqual(running(), '0');
  passed(`the decoys start isolated, at ${host}`);

  const ports = ubuntu("ss -ltnH | awk '{print $4}' | grep -E ':(2323|8080)$' | sort").split('\n');
  assert.deepEqual(ports, [`${host}:2323`, `${host}:8080`]);
  passed('they listen on the private address only');

  assert.match(await talk(host, 8080, [get('/')]), /200 OK[^]*<form method="post" action="\/login">/);
  assert.match(await talk(host, 8080, [get(`/${SECRET}?x=${SECRET}`)]), /404 Not Found/);
  const form = `user=${SECRET}&password=${SECRET}`;
  const login = () => talk(host, 8080, [`POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: ${form.length}\r\n\r\n${form}`]);
  const answers = await Promise.all([login(), login(), login(), login()]);
  answers.forEach((a) => assert.ok(a.includes('Wrong user name') && !a.includes(SECRET)));
  await wait(300);
  assert.deepEqual(events(), ['Honeypot login attempt: fake admin page', 'Honeypot visited: fake admin page']);
  await login();
  await wait(300);
  assert.ok(events().includes('Honeypot brute force: fake admin page'));
  passed('web logins always fail; the fifth counts as password guessing');

  await talk(host, 2323, [get('/')]);
  await wait(300);
  assert.ok(!events().includes('Honeypot login attempt: fake remote login'), 'a browser on the wrong port is no login');
  const session = await talk(host, 2323, ['\xff\xfd\x03\xff\xfa\x18\x00xterm\xff\xf0root\r\n', `${SECRET}\r\n`, 'admin\r\0', `${SECRET}\r\0`, '; id\n', '$(reboot)\n'], 1.3);
  assert.equal(session.match(/Login incorrect/g)?.length, 3);
  assert.ok(!session.includes(SECRET));
  await wait(300);
  assert.ok(events().includes('Honeypot login attempt: fake remote login'));
  passed('telnet logins always fail; the visit ends after three');

  const held = await Promise.all(Array.from({ length: 14 }, () => visit(host, 2323, [], 0, 1.5)));
  const alive = held.filter((h) => !h.ended).length;
  assert.equal(alive, 10, `${alive} connections stayed open`);
  await Promise.all([
    talk(host, 8080, ['A'.repeat(200_000)]),
    talk(host, 8080, ['POST /login HTTP/1.1\r\nContent-Length: 999999999999\r\n\r\n']),
    talk(host, 8080, ['\0\xff\x16\x03\x01\r\n\r\n']),
    talk(host, 2323, ['B'.repeat(5000)]),
  ]);
  await Promise.all(Array.from({ length: 200 }, () => talk(host, 8080, ['x\r\n\r\n'], 0)));
  assert.match(await talk(host, 8080, [get('/')]), /200 OK/);
  assert.equal(events().length, 5, 'broken input and 200 quick visits added no alert');
  passed('limits hold: broken input and floods neither stop it nor add alerts');

  assert.ok(!JSON.stringify([...db.tables]).includes(SECRET));
  passed('nothing a visitor typed was saved');

  assert.deepEqual(await stopHoneypot(), { stopped: true });
  assert.equal(running(), '0');
  assert.equal(ubuntu("ss -ltnH | grep -cE ':(2323|8080) ' || true"), '0');
  passed('stopping closes the ports and leaves no process behind');

  assert.equal((await startHoneypot()).started, true);
  const spy = await launchInUbuntu(); // a second one must not get the ports
  let answer = '';
  spy.stdout!.on('data', (d) => (answer += d));
  await new Promise((r) => spy.once('close', r));
  assert.match(answer, /Port 2323 in Ubuntu is already in use/);
  await stopHoneypot();
  passed('a second start is refused clearly');

  const bare = ubuntu(`cd "$(wslpath '${process.cwd()}')/server/honeypot" && python3 -I -S decoy.py < /dev/null || true`);
  assert.match(bare, /not isolated/);
  passed('without the sandbox the decoys refuse to open');
  console.log('All honeypot sandbox checks passed');
} catch (err) {
  console.log(`FAIL ${step}\n`, err, getHoneypotStatus());
  process.exitCode = 1;
} finally {
  visitor.stdin.end();
  await stopHoneypot();
  setHoneypotForTest(null);
}
process.exit();
