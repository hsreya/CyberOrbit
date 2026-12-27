import React, { useCallback, useEffect, useState } from 'react';
import { Loader2, Radar } from 'lucide-react';
import { apiGet, apiPost, requestAccessToken, TOKEN_SAVED_EVENT } from '../lib/api';
import type { CoverageItem, CoverageState, SelfTestScenarioResult, SelfTestStatus } from '../types';

const CARD = 'bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm text-xs text-[#253835] mb-5';
const BUTTON =
  'bg-[#d49b28] hover:bg-[#b8821a] text-white font-bold px-5 py-2.5 rounded-full text-xs border-none cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed';

const OUTCOME: Record<SelfTestScenarioResult['outcome'], { label: string; style: string }> = {
  caught: { label: 'Caught', style: 'bg-[#e8f5e9] text-[#1f5f49]' },
  missed: { label: 'Missed', style: 'bg-[#fde8e8] text-[#7a1f1f]' },
  quiet: { label: 'Correctly quiet', style: 'bg-[#e8f5e9] text-[#1f5f49]' },
  false_alarm: { label: 'False alarm', style: 'bg-[#fdf3e1] text-[#6b4a0c]' },
};

const STATE: Record<CoverageState, { label: string; meaning: string; style: string }> = {
  caught: { label: 'Tested, caught', meaning: 'The self-test caught an example.', style: 'bg-[#e8f5e9] border-[#2d9d78] text-[#1f5f49]' },
  missed: { label: 'Tested, missed', meaning: 'The self-test attack got through.', style: 'bg-[#fde8e8] border-[#d94b4b] text-[#7a1f1f]' },
  untested: { label: 'Rules only', meaning: 'Rules are installed, but nobody has tested them here.', style: 'bg-[#fdf3e1] border-[#d49b28] text-[#6b4a0c]' },
  blind: { label: 'Blind spot', meaning: 'No tagged rule and no test.', style: 'bg-white border-[#6c8582] border-dashed text-[#253835]' },
};

const DETECTOR = { suricata: 'Suricata', behavior_model: 'Behavior model', check_in_timing: 'Check-in timing' };

function duration(seconds: number): string {
  if (seconds < 100) return `${Math.round(seconds)} seconds`;
  return `${(seconds / 60).toFixed(1)} minutes`;
}

function timing(seconds: number): string {
  return seconds < 1 ? 'within 1 second' : `after ${duration(seconds)}`;
}

const SHOWN_HITS = 3;

/** Rough order of an attack. */
const TACTICS = [
  'Reconnaissance', 'Initial Access', 'Execution', 'Persistence', 'Defense Evasion', 'Credential Access', 'Discovery',
  'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact',
];

const Hits: React.FC<{ hits: SelfTestScenarioResult['hits'] }> = ({ hits }) => (
  <ul className="m-0 pl-4 list-disc">
    {hits.map((h) => (
      <li key={`${h.detector}|${h.title}`}>
        <b>{DETECTOR[h.detector]}:</b> {h.title} ({h.count}×, {timing(h.seconds)})
      </li>
    ))}
  </ul>
);

const Scenario: React.FC<{ s: SelfTestScenarioResult }> = ({ s }) => (
  <li className="border border-[#d4deda] rounded-2xl p-4 bg-[#f7faf9]">
    <div className="flex flex-wrap items-center gap-2">
      <span className={`font-extrabold px-2.5 py-1 rounded-full ${OUTCOME[s.outcome].style}`}>{OUTCOME[s.outcome].label}</span>
      <b className="text-sm">{s.name}</b>
      {s.outcome === 'caught' && <span>first alert {timing(s.hits[0].seconds)}</span>}
    </div>
    <p className="my-2">{s.description}</p>
    {/* CyberOrbit's own detectors are always shown: they work independently of Suricata's rules. */}
    <Hits hits={s.hits.filter((h, i) => i < SHOWN_HITS || h.detector !== 'suricata')} />
    {s.hits.filter((h, i) => i >= SHOWN_HITS && h.detector === 'suricata').length > 0 && (
      <details className="mt-1">
        <summary className="cursor-pointer font-bold">
          {s.hits.filter((h, i) => i >= SHOWN_HITS && h.detector === 'suricata').length} more alerts
        </summary>
        <Hits hits={s.hits.filter((h, i) => i >= SHOWN_HITS && h.detector === 'suricata')} />
      </details>
    )}
    {s.outcome === 'caught' && !s.named && (
      <p className="mt-2 mb-0">
        No alert named the exact technique ({s.techniqueId}), so an analyst would have to work that out.
      </p>
    )}
    <p className="mt-2 mb-0 text-[#5a716e]">
      {s.origin}. {s.packets.toLocaleString()} packets over {duration(s.seconds)}.
    </p>
  </li>
);

const CoverageMap: React.FC<{ items: CoverageItem[] }> = ({ items }) => {
  const [selected, setSelected] = useState<CoverageItem | null>(null);
  const tactics = [...new Set<string>(items.map((i) => i.tactic))].sort((a, b) => TACTICS.indexOf(a) - TACTICS.indexOf(b));
  return (
    <>
      <ul className="list-none p-0 m-0 mb-4 flex flex-wrap gap-x-5 gap-y-2">
        {(Object.keys(STATE) as CoverageState[]).map((state) => (
          <li key={state}>
            <span className={`inline-block font-bold px-2 py-0.5 rounded-md border ${STATE[state].style}`}>
              {STATE[state].label}: {items.filter((i) => i.state === state).length}
            </span>{' '}
            {STATE[state].meaning}
          </li>
        ))}
      </ul>
      <div className="grid gap-4 [grid-template-columns:repeat(auto-fill,minmax(210px,1fr))]">
        {tactics.map((tactic) => (
          <div key={tactic}>
            <h4 className="text-xs font-extrabold mt-0 mb-1.5">{tactic}</h4>
            <div className="flex flex-col gap-1.5">
              {items
                .filter((i) => i.tactic === tactic)
                .map((i) => (
                  <button
                    key={i.techniqueId}
                    type="button"
                    aria-pressed={selected?.techniqueId === i.techniqueId}
                    onClick={() => setSelected(selected?.techniqueId === i.techniqueId ? null : i)}
                    className={`text-left text-xs rounded-lg border px-2.5 py-1.5 cursor-pointer ${STATE[i.state].style}`}
                  >
                    <b className="font-mono-code">{i.techniqueId}</b> {i.techniqueName}
                    <span className="block">{STATE[i.state].label}</span>
                    {selected?.techniqueId === i.techniqueId && <span className="block mt-1 font-bold">{i.note}</span>}
                  </button>
                ))}
            </div>
          </div>
        ))}
      </div>
    </>
  );
};

export const DetectionTestView: React.FC = () => {
  const [status, setStatus] = useState<SelfTestStatus | null>(null);
  const [needsToken, setNeedsToken] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await apiGet('/api/self-test');
      const body = await res.json();
      setNeedsToken(res.status === 401);
      if (res.ok) {
        setStatus(body);
        setError(null);
      } else if (res.status !== 401) setError(body.error || 'The results could not be loaded.');
    } catch {
      setError('The results could not be loaded: server not reachable.');
    }
  }, []);

  useEffect(() => {
    load();
    window.addEventListener(TOKEN_SAVED_EVENT, load);
    return () => window.removeEventListener(TOKEN_SAVED_EVENT, load);
  }, [load]);

  const running = Boolean(status?.running);
  useEffect(() => {
    if (!running) return;
    const timer = setInterval(load, 2000);
    return () => clearInterval(timer);
  }, [running, load]);

  const start = async () => {
    setError(null);
    try {
      const res = await apiPost('/api/self-test/run');
      const body = await res.json();
      if (res.ok) setStatus(body);
      else setError(body.error || 'The test did not start.');
    } catch {
      setError('The test did not start: server not reachable.');
    }
  };

  const result = status?.result ?? null;
  const attacks = result?.scenarios.filter((s) => s.techniqueId) ?? [];
  const caught = attacks.filter((s) => s.outcome === 'caught').length;
  const normal = result?.scenarios.find((s) => !s.techniqueId);
  const problem = error || status?.error;

  return (
    <div>
      <section className={CARD}>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-2xl">
            <h2 className="font-display text-xl font-extrabold m-0 flex items-center gap-2">
              <Radar className="w-5 h-5 text-[#d49b28]" /> Can we catch it?
            </h2>
            <p className="mt-3 mb-0">
              Replays recorded attacks through your installed Suricata rules and CyberOrbit&apos;s own detectors. Nothing is
              sent over your network, and the results stay out of your real alerts.
            </p>
          </div>
          {!needsToken && (
            <button type="button" className={BUTTON} onClick={start} disabled={!status?.available || running}>
              {running ? 'Testing…' : result ? 'Test again' : 'Run the test'}
            </button>
          )}
        </div>

        <div aria-live="polite">
          {needsToken && (
            <p className="mt-3 mb-0">
              These results show what an attacker could do unseen, so they need the access token.{' '}
              <button type="button" className={BUTTON} onClick={requestAccessToken}>
                Enter access token
              </button>
            </p>
          )}
          {problem && (
            <p role="alert" className="mb-0 font-bold text-[#b53a3a]">
              {problem}
              {result && ' The results below are from an earlier test.'}
            </p>
          )}
          {status && !status.available && <p className="mt-3 mb-0 font-bold">{status.reason}</p>}
          {running && (
            <p className="mt-3 mb-0 flex items-center gap-2">
              <Loader2 className="w-4 h-4 animate-spin" /> Suricata is loading its rules and replaying the attacks. This
              usually takes under a minute.
            </p>
          )}
          {status && !result && !running && !problem && status.available && <p className="mt-3 mb-0">No test has been run yet.</p>}
        </div>

        {result && !needsToken && (
          <>
            <p className="text-lg font-extrabold mt-5 mb-1">
              {caught} of {attacks.length} attacks caught
              {normal && (normal.outcome === 'quiet' ? ', no false alarm on normal traffic' : ', but normal traffic also raised an alert')}
            </p>
            <p className="mt-0 mb-4 text-[#5a716e]">
              Tested {new Date(result.finishedAt).toLocaleString()} with Suricata {result.suricataVersion} and{' '}
              {result.activeRules.toLocaleString()} active rules.
            </p>
            <ul className="list-none p-0 m-0 grid gap-3 lg:grid-cols-2">
              {result.scenarios.map((s) => (
                <Scenario key={s.id} s={s} />
              ))}
            </ul>
            <p className="mt-4 mb-0 text-[#5a716e]">
              This checks one example of each attack, so "caught" does not mean every version would be. Times are
              measured inside the recording. Times for CyberOrbit&apos;s own detectors include Suricata&apos;s wait before it logs a
              finished connection. Suricata&apos;s notes about odd packets are not counted, because normal traffic causes
              them too.
            </p>
          </>
        )}
      </section>

      {result && !needsToken && status && (
        <section className={CARD}>
          <h3 className="font-display text-lg font-extrabold mt-0 mb-1">Blind-spot map</h3>
          <p className="mt-0 mb-4">
            {status.coverage.length} MITRE ATT&CK techniques that can show up in network traffic. This is a selection, not
            the full list. Select one for details.
          </p>
          <CoverageMap items={status.coverage} />
          <h4 className="text-xs font-extrabold mt-5 mb-1">Out of sight for any network sensor</h4>
          <p className="m-0">
            These happen inside a computer, so CyberOrbit cannot see them:{' '}
            {status.outOfSight.map((t) => `${t.techniqueId} ${t.techniqueName}`).join(', ')}. These are examples. Your
            sensor also only sees traffic that reaches Ubuntu (WSL2), not all Windows traffic.
          </p>
        </section>
      )}
    </div>
  );
};
