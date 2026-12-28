import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { loadServerEnv } from '../server/db/supabaseAdmin.ts';

// Tries the installed helper on a private network inside Ubuntu. Your real firewall is not touched.
loadServerEnv();
const distro = (process.env.SURICATA_WSL_DISTRO || 'Ubuntu').trim();
const run = 'REAL_NET=$(readlink /proc/self/ns/net) exec unshare -rn /usr/bin/python3 -I proof.py';
const done = spawnSync('wsl.exe', ['-d', distro, '--cd', path.resolve('server/firewall'), '--exec', 'bash', '-c', run], {
  stdio: 'inherit',
  timeout: 90_000,
});
process.exitCode = done.status ?? 1;
