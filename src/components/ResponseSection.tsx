import React, { useEffect, useState } from 'react';
import { apiGet } from '../lib/api';
import type { Investigation, ResponseImpact, ResponsePlan, ResponseSuggestion } from '../types';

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
};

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

function choices(s: ResponseSuggestion): Decision[] {
  if (s.action === 'manual_step') return s.state === 'done' ? [] : s.state === 'declined' ? ['done'] : ['done', 'declined'];
  if (s.state === 'active') return ['ended'];
  return s.state === 'declined' ? ['approved'] : ['approved', 'declined'];
}

function duration(minutes: number): string {
  if (minutes < 1440) return `${minutes / 60} hour${minutes === 60 ? '' : 's'}`;
  return `${minutes / 1440} day${minutes === 1440 ? '' : 's'}`;
}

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
  const [form, setForm] = useState<{ key: string; decision: Decision } | null>(null);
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

  const openForm = (key: string, decision: Decision) => {
    setForm({ key, decision });
    setNote('');
    setMinutes(60);
  };

  return (
    <>
      <h5 className="text-xs font-extrabold text-[#253835] mt-5 mb-2">Response</h5>
      <p className="bg-[#fdf3e1] border border-[#d49b28] text-[#6b4a0c] rounded-xl px-3 py-2 mt-0 mb-2">
        <b>Simulation only.</b> CyberOrbit does not change any firewall or computer. It shows what an action would have
        stopped and records your decision.
      </p>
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
              <span className={`font-bold px-2 py-0.5 rounded-full ${STATE[s.state].style}`}>{STATE[s.state].label}</span>
              {!s.simulated && <span className="text-[#5a716e]">Done by a person, not by CyberOrbit</span>}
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
                <summary className="cursor-pointer font-bold">What a real action would look like (not run)</summary>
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
                {form.decision === 'approved' && (
                  <label>
                    Run the simulation for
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
                    {BUTTON[form.decision]}
                  </button>
                  <button type="button" className={SMALL} onClick={() => setForm(null)}>
                    Cancel
                  </button>
                </div>
              </form>
            ) : (
              <div className="flex flex-wrap gap-1.5 mt-2">
                {choices(s).map((d) => (
                  <button
                    key={d}
                    type="button"
                    className={SMALL}
                    disabled={busy || (d === 'approved' && Boolean(s.refused))}
                    onClick={() => openForm(s.key, d)}
                  >
                    {BUTTON[d]}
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
