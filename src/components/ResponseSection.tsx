import React, { useEffect, useState } from 'react';
import { apiGet } from '../lib/api';
import type { FirewallStatus, Investigation, ResponseImpact, ResponsePlan, ResponseSuggestion } from '../types';

const FIELD = 'w-full border border-[#d4deda] bg-white text-[#253835] p-2 rounded-xl text-xs';
const PRIMARY =
  'bg-[#d49b28] hover:bg-[#b8821a] text-white font-bold px-4 py-2 rounded-full text-xs border-none cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed';
const SMALL =
  'bg-[#dce3e0] text-[#253835] font-bold px-2.5 py-1 rounded-full text-[11px] border-none cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed';

type Decision = 'approved' | 'declined' | 'ended' | 'done';

const STATE: Record<ResponseSuggestion['state'], { label: string; style: string }> = {
  suggested: { label: 'Suggested', style: 'bg-[#dce3e0] text-[#253835]' },
  active: { label: 'Simulation running', style: 'bg-[#fdf3e1] text-[#6b4a0c]' },
  expired: { label: 'Simulation finished', style: 'bg-[#dce3e0] text-[#253835]' },
  ended: { label: 'Simulation ended', style: 'bg-[#dce3e0] text-[#253835]' },
  declined: { label: 'Declined', style: 'bg-[#dce3e0] text-[#253835]' },
  done: { label: 'Done', style: 'bg-[#e8f5e9] text-[#1f5f49]' },
  failed: { label: 'Block failed', style: 'bg-[#fde8e8] text-[#7a1f1f]' },
  lost: { label: 'Approved, but not blocked now', style: 'bg-[#fde8e8] text-[#7a1f1f]' },
  unknown: { label: 'Block status unknown', style: 'bg-[#fde8e8] text-[#7a1f1f]' },
};

const REAL_STATE: Partial<typeof STATE> = {
  active: { label: 'Blocked now', style: 'bg-[#e8f5e9] text-[#1f5f49]' },
  ended: { label: 'Unblocked', style: 'bg-[#dce3e0] text-[#253835]' },
  expired: { label: 'Block finished', style: 'bg-[#dce3e0] text-[#253835]' },
};
const stateOf = (s: ResponseSuggestion) => (s.action === 'block_address' && !s.simulated && REAL_STATE[s.state]) || STATE[s.state];

const BUTTON: Record<Decision, string> = {
  approved: 'Approve simulation',
  declined: 'Decline',
  ended: 'End simulation',
  done: 'Mark as done',
};

const REASON: Record<Decision, string> = {
  approved: 'Why is this the right action?',
  declined: 'Why not?',
  ended: 'Why end it?',
  done: 'What was done, and what did you find?',
};

const buttonText = (s: ResponseSuggestion, d: Decision) =>
  d === 'ended' && s.action === 'block_address' && !s.simulated ? 'Unblock' : BUTTON[d];

function choices(s: ResponseSuggestion): Decision[] {
  if (s.action === 'manual_step') return s.state === 'done' ? [] : s.state === 'declined' ? ['done'] : ['done', 'declined'];
  if (s.state === 'active' || s.state === 'unknown') return ['ended'];
  return s.state === 'declined' ? ['approved'] : ['approved', 'declined'];
}

function duration(minutes: number): string {
  if (minutes < 1440) return `${minutes / 60} hour${minutes === 60 ? '' : 's'}`;
  return `${minutes / 1440} day${minutes === 1440 ? '' : 's'}`;
}

function timeLeft(seconds: number): string {
  if (seconds < 90) return `${seconds} seconds`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} minutes`;
  return seconds < 129_600 ? `${Math.round(seconds / 3600)} hours` : `${Math.round(seconds / 86_400)} days`;
}

/** What is really blocked, with the emergency stop. */
const FirewallBox: React.FC<{ firewall: FirewallStatus; busy: boolean; save: Props['save'] }> = ({ firewall, busy, save }) => {
  const { ready, reason, blocks } = firewall;
  if (!ready) {
    return (
      <p className="bg-[#fdf3e1] border border-[#d49b28] text-[#6b4a0c] rounded-xl px-3 py-2 mt-0 mb-2">
        <b>Simulation only.</b> {reason} Until then, CyberOrbit shows what an action would have stopped and records your
        decision.
      </p>
    );
  }
  const unblockAll = () => {
    const why = window.prompt('Remove every block now? Enter a reason. It is saved in the history.')?.trim();
    if (why) void save('/api/firewall/unblock-all', { note: why });
  };
  return (
    <div className="bg-[#fdf3e1] border border-[#d49b28] text-[#6b4a0c] rounded-xl px-3 py-2 mb-2">
      <b>Real blocking is available for outside addresses.</b> It covers Ubuntu (WSL) only, not Windows or other
      computers. Nothing is blocked without your approval. Isolating a computer is always a simulation.
      {blocks.length > 0 ? (
        <>
          <ul className="my-1.5 pl-4 list-disc">
            {blocks.map((b) => (
              <li key={b.address}>
                <b>{b.address}</b> is blocked for {timeLeft(b.secondsLeft)} more, {b.packets.toLocaleString()} packets dropped
              </li>
            ))}
          </ul>
          <button type="button" className={SMALL} disabled={busy} onClick={unblockAll}>
            Unblock all
          </button>
        </>
      ) : (
        <div className="mt-1">Nothing is blocked right now.</div>
      )}
    </div>
  );
};

function impactText(impact: ResponseImpact): string {
  if (impact.connections === 0) return 'no recorded connections';
  const many = `${impact.connections.toLocaleString()} connection${impact.connections === 1 ? '' : 's'}`;
  const with_ = impact.peers.slice(0, 3).map((p) => p.address).join(', ');
  const more = impact.peerCount > 3 ? ` and ${impact.peerCount - 3} more` : '';
  return `${many} with ${with_}${more}${impact.partial ? ' (addresses from the newest ones)' : ''}`;
}

interface Props {
  url: string;
  /** Reloads the plan whenever the investigation was reloaded. */
  investigation: Investigation;
  busy: boolean;
  titleOf: (alertId: string) => string;
  save: (path: string, body: Record<string, unknown>) => Promise<boolean>;
}

export const ResponseSection: React.FC<Props> = ({ url, investigation, busy, titleOf, save }) => {
  const [plan, setPlan] = useState<ResponsePlan | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState<{ key: string; decision: Decision; real: boolean } | null>(null);
  const [note, setNote] = useState('');
  const [minutes, setMinutes] = useState(60);

  useEffect(() => {
    let current = true;
    (async () => {
      try {
        const res = await apiGet(`${url}/response`);
        const body = await res.json();
        if (!current) return;
        if (res.ok) setPlan(body);
        setError(res.ok ? null : body.error || 'The suggestions could not be loaded.');
      } catch {
        if (current) setError('The suggestions could not be loaded: server not reachable.');
      }
    })();
    return () => {
      current = false;
    };
  }, [url, investigation]);

  const openForm = (key: string, decision: Decision, real = false) => {
    setForm({ key, decision, real });
    setNote('');
    setMinutes(60);
  };

  return (
    <>
      <h5 className="text-xs font-extrabold text-[#253835] mt-5 mb-2">Response</h5>
      {plan && <FirewallBox firewall={plan.firewall} busy={busy} save={save} />}
      {error && (
        <p role="alert" className="font-bold text-[#b53a3a] m-0 mb-2">
          {error}
        </p>
      )}
      {!plan && !error && <p className="m-0">Working out suggestions…</p>}
      {plan?.reason && <p className="m-0">{plan.reason}</p>}
      <ul className="list-none p-0 m-0 flex flex-col gap-2">
        {plan?.suggestions.map((s) => (
          <li key={s.key} className="bg-[#f7faf9] border border-[#d4deda] rounded-2xl p-3">
            <div className="flex flex-wrap items-center gap-2">
              <b className="text-sm">{s.title}</b>
              <span className={`font-bold px-2 py-0.5 rounded-full ${stateOf(s).style}`}>{stateOf(s).label}</span>
              {s.action === 'manual_step' && <span className="text-[#5a716e]">Done by a person, not by CyberOrbit</span>}
            </div>
            <p className="my-1.5">
              {s.why}
              {s.evidenceIds.length > 0 &&
                ` Based on ${s.evidenceIds.length} alert${s.evidenceIds.length === 1 ? '' : 's'}: ${[
                  ...new Set(s.evidenceIds.map(titleOf)),
                ]
                  .slice(0, 3)
                  .join('; ')}.`}
            </p>
            {s.impact && (
              <p className="my-1.5">
                <b>In the past 7 days it would have stopped:</b> {impactText(s.impact)}.
              </p>
            )}
            {s.soFar && (
              <p className="my-1.5">
                <b>Since approval it would have stopped:</b> {impactText(s.soFar)}.
              </p>
            )}
            {s.droppedPackets !== null && (
              <p className="my-1.5">
                <b>Dropped so far:</b> {s.droppedPackets.toLocaleString()} packets.
              </p>
            )}
            {s.state === 'lost' && (
              <p className="my-1.5 font-bold text-[#b53a3a]">
                The approved time is not over, but the firewall does not have this block. Ubuntu was probably restarted, or
                someone removed it. Approve it again if it is still needed.
              </p>
            )}
            {s.warnings.length > 0 && (
              <ul className="my-1.5 pl-4 list-disc">
                {s.warnings.map((w) => (
                  <li key={w}>{w}</li>
                ))}
              </ul>
            )}
            {s.decision && (
              <p className="my-1.5 text-[#5a716e]">
                Last decision by {s.decision.actor}, {new Date(s.decision.at).toLocaleString()}: "{s.decision.note}".
                {s.state === 'active' && s.decision.until && ` Runs until ${new Date(s.decision.until).toLocaleString()}.`}
              </p>
            )}
            {s.refused && <p className="my-1.5 font-bold text-[#b53a3a]">{s.refused}</p>}
            {s.commands && (
              <details className="my-1.5">
                <summary className="cursor-pointer font-bold">How to do this on Windows yourself (CyberOrbit does not run this)</summary>
                <p className="my-1.5">{s.commands.where}:</p>
                <pre className="bg-[#253835] text-white p-3 rounded-xl text-[11px] font-mono-code overflow-auto m-0 whitespace-pre-wrap">
                  {`# Do it\n${s.commands.run}\n\n# Undo it\n${s.commands.undo}`}
                </pre>
              </details>
            )}

            {form?.key === s.key ? (
              <form
                className="flex flex-col gap-2 mt-2"
                onSubmit={async (e) => {
                  e.preventDefault();
                  const body = { ...form, note, ...(form.decision === 'approved' ? { minutes } : {}) };
                  if (await save('response', body)) setForm(null);
                }}
              >
                {form.real && (
                  <p className="m-0 font-bold text-[#b53a3a]">
                    This is a real block. Ubuntu will drop all traffic to and from {s.target}. It ends by itself.
                  </p>
                )}
                {form.decision === 'approved' && (
                  <label>
                    {form.real ? `Block ${s.target} for` : 'Run the simulation for'}
                    <select className={`${FIELD} mt-1`} value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
                      {plan.durationsMinutes.map((m) => (
                        <option key={m} value={m}>
                          {duration(m)}
                        </option>
                      ))}
                    </select>
                  </label>
                )}
                <label>
                  {REASON[form.decision]}
                  <input required autoFocus maxLength={4000} className={`${FIELD} mt-1`} value={note} onChange={(e) => setNote(e.target.value)} />
                </label>
                <div className="flex gap-2">
                  <button type="submit" className={PRIMARY} disabled={busy}>
                    {form.real ? `Block ${s.target} now` : buttonText(s, form.decision)}
                  </button>
                  <button type="button" className={SMALL} onClick={() => setForm(null)}>
                    Cancel
                  </button>
                </div>
              </form>
            ) : (
              <div className="flex flex-wrap gap-1.5 mt-2">
                {s.canBlock && choices(s).includes('approved') && (
                  <button type="button" className={SMALL} disabled={busy} onClick={() => openForm(s.key, 'approved', true)}>
                    Block for real…
                  </button>
                )}
                {choices(s).map((d) => (
                  <button
                    key={d}
                    type="button"
                    className={SMALL}
                    disabled={busy || (d === 'approved' && Boolean(s.refused))}
                    onClick={() => openForm(s.key, d)}
                  >
                    {buttonText(s, d)}
                  </button>
                ))}
              </div>
            )}
          </li>
        ))}
      </ul>
    </>
  );
};
