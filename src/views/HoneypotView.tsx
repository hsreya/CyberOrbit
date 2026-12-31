import React, { useCallback, useEffect, useState } from 'react';
import { Bug, Loader2 } from 'lucide-react';
import { apiGet, apiPost, requestAccessToken, TOKEN_SAVED_EVENT } from '../lib/api';
import type { HoneypotStatus } from '../types';

const CARD = 'bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm text-xs text-[#253835] mb-5';
const BUTTON =
  'bg-[#d49b28] hover:bg-[#b8821a] text-white font-bold px-5 py-2.5 rounded-full text-xs border-none cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed';
const STATE: Record<HoneypotStatus['state'], { label: string; style: string }> = {
  off: { label: 'Off', style: 'bg-[#dce3e0] text-[#253835]' },
  starting: { label: 'Starting…', style: 'bg-[#fdf3e1] text-[#6b4a0c]' },
  on: { label: 'On', style: 'bg-[#e8f5e9] text-[#1f5f49]' },
  stopping: { label: 'Stopping…', style: 'bg-[#fdf3e1] text-[#6b4a0c]' },
};
const ALERTS = [
  ['Visited', 'Medium', 'Somebody connected.'],
  ['Login attempt', 'High', 'Somebody sent a user name and password.'],
  ['Brute force', 'High', 'The same address tried 5 or more logins within 10 minutes.'],
];

export const HoneypotView: React.FC = () => {
  const [status, setStatus] = useState<HoneypotStatus | null>(null);
  const [needsToken, setNeedsToken] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await apiGet('/api/honeypot');
      const body = await res.json();
      setNeedsToken(res.status === 401);
      if (res.ok) setStatus(body);
      setError(res.ok || res.status === 401 ? null : body.error || 'The honeypot status could not be loaded.');
    } catch {
      setError('The honeypot status could not be loaded: server not reachable.');
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = setInterval(load, 3000);
    window.addEventListener(TOKEN_SAVED_EVENT, load);
    return () => {
      clearInterval(timer);
      window.removeEventListener(TOKEN_SAVED_EVENT, load);
    };
  }, [load]);

  const change = async (action: 'start' | 'stop') => {
    setBusy(true);
    try {
      const res = await apiPost(`/api/honeypot/${action}`);
      const body = await res.json();
      if (res.ok) setStatus(body);
      // The reason a start failed is part of the status, so it survives the next refresh.
      await load();
      if (!res.ok) setError(body.error || 'That did not work.');
    } catch {
      setError('That did not work: server not reachable.');
    } finally {
      setBusy(false);
    }
  };

  const on = status?.state === 'on';
  const problem = error || status?.error;

  return (
    <div>
      <section className={CARD}>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-2xl">
            <h2 className="font-display text-xl font-extrabold m-0 flex items-center gap-2">
              <Bug className="w-5 h-5 text-[#d49b28]" /> Honeypot
              {status && !needsToken && (
                <span role="status" className={`text-xs px-2.5 py-1 rounded-full ${STATE[status.state].style}`}>
                  {STATE[status.state].label}
                </span>
              )}
            </h2>
            <p className="mt-3 mb-0">
              Fake services in Ubuntu that nobody has a reason to use. If something connects to them, you get an alert.
            </p>
          </div>
          {status && !needsToken && (
            <button
              type="button"
              className={BUTTON}
              onClick={() => change(on ? 'stop' : 'start')}
              disabled={busy || !status.available || !['on', 'off'].includes(status.state)}
            >
              {busy && <Loader2 className="w-3.5 h-3.5 animate-spin inline mr-1.5" />}
              {on ? 'Stop the honeypot' : 'Start the honeypot'}
            </button>
          )}
        </div>
        {needsToken && (
          <p className="mt-3 mb-0">
            The honeypot needs the access token.{' '}
            <button type="button" className={BUTTON} onClick={requestAccessToken}>
              Enter access token
            </button>
          </p>
        )}
        {!needsToken && problem && <p role="alert" className="mt-3 mb-0 font-bold text-[#b53a3a]">{problem}</p>}
        {!needsToken && status && !status.available && <p className="mt-3 mb-0 font-bold">{status.reason}</p>}
        {!needsToken && status?.saveError && (
          <p role="alert" className="mt-3 mb-0 font-bold text-[#b53a3a]">
            {status.alertsWaiting} alert{status.alertsWaiting === 1 ? ' is' : 's are'} not saved yet: {status.saveError}{' '}
            CyberOrbit keeps trying. Restarting the server would lose them.
          </p>
        )}
      </section>

      {status && !needsToken && (
        <div className="grid gap-5 lg:grid-cols-2 items-start">
          <section className={CARD}>
            <h3 className="font-display text-base font-extrabold mt-0 mb-3">Decoys</h3>
            <ul className="list-none p-0 m-0 flex flex-col gap-2">
              {status.decoys.map((d) => (
                <li key={d.id} className="border border-[#d4deda] rounded-2xl p-3 bg-[#f7faf9] flex flex-wrap justify-between gap-2">
                  <b className="first-letter:uppercase">{d.name}</b>
                  <span className="font-mono-code">
                    {!status.address ? `port ${d.port}, closed` : `${d.id === 'web' ? 'http://' : ''}${status.address}:${d.port}`}
                  </span>
                </li>
              ))}
            </ul>
            <h3 className="font-display text-base font-extrabold mt-5 mb-1">Since the last start</h3>
            <p className="m-0">
              {status.visits} connection{status.visits === 1 ? '' : 's'}, {status.alertsSaved} alert
              {status.alertsSaved === 1 ? '' : 's'} saved
              {status.alertsSkipped > 0 && `, ${status.alertsSkipped} left out because of a flood`}.
            </p>
            {status.lastFinding && (
              <p className="mt-1 mb-0">
                Latest: <b>{status.lastFinding.event}</b> from <span className="font-mono-code">{status.lastFinding.address}</span>,{' '}
                {new Date(status.lastFinding.at).toLocaleString()}
              </p>
            )}
            <p className="mt-2 mb-0 text-[#5a716e]">
              The same alert about the same address comes at most once in 10 minutes. One visit with a browser is often
              several connections.
            </p>
          </section>

          <section className={CARD}>
            <h3 className="font-display text-base font-extrabold mt-0 mb-3">What an alert means</h3>
            <ul className="list-disc pl-4 m-0 flex flex-col gap-1">
              {ALERTS.map(([name, severity, meaning]) => (
                <li key={name}><b>{name}</b> ({severity}): {meaning}</li>
              ))}
            </ul>
            <p className="mt-3 mb-0">
              An alert is suspicious, not proof of an attack. Your own test or a curious colleague looks the same.
            </p>
            <h3 className="font-display text-base font-extrabold mt-5 mb-3">Limits</h3>
            <ul className="list-disc pl-4 m-0 flex flex-col gap-1">
              <li>Only this computer can normally reach the decoys, so they do not catch attackers from the internet.</li>
              <li>Every login fails. User names and passwords are thrown away, never saved. Still, do not type a real one.</li>
              <li>The honeypot never blocks anybody. It is off after every restart of the server.</li>
            </ul>
          </section>
        </div>
      )}
    </div>
  );
};
