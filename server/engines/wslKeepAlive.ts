import { spawn } from 'node:child_process';

const RESTART_DELAY_MS = 15_000;
let started = false;

/**
 * WSL shuts a distro down when no Windows process is attached, which stops Suricata too.
 * This holds one idle session open while the server runs. The session runs `cat` on a pipe
 * we own, so it ends by itself when this process exits for any reason.
 */
export function startWslKeepAlive() {
  const distro = (process.env.SURICATA_WSL_DISTRO || '').trim();
  const disabled = (process.env.SURICATA_WSL_KEEPALIVE || '').trim().toLowerCase() === 'false';
  if (started || disabled || !distro || process.platform !== 'win32') return;
  started = true;

  const open = () => {
    let finished = false;
    const child = spawn('wsl.exe', ['-d', distro, '--exec', 'cat'], {
      stdio: ['pipe', 'ignore', 'ignore'],
      windowsHide: true,
    });
    const retry = (reason: string) => {
      if (finished) return;
      finished = true;
      console.warn(`[wsl] Keep-alive session for ${distro} ended (${reason}); retrying.`);
      setTimeout(open, RESTART_DELAY_MS).unref();
    };
    child.stdin.on('error', () => undefined);
    child.on('error', (err) => retry(err.message));
    child.on('exit', (code) => retry(`exit code ${code}`));
  };

  open();
  console.log(`[wsl] Keeping ${distro} running while CyberOrbit is running.`);
}
