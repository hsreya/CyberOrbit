import React, { useCallback, useEffect, useState } from 'react';
import { apiGet, apiPost, TOKEN_SAVED_EVENT } from '../lib/api';
import type { AlertFeedbackOverview, AnomalyEvent } from '../types';

const NAME_KEY = 'cyberorbit-analyst-name';
const FIELD = 'w-full border border-[#d4deda] bg-white text-[#253835] p-2 rounded-xl text-xs mt-1';
const PRIMARY =
  'bg-[#d49b28] hover:bg-[#b8821a] text-white font-bold px-4 py-2 rounded-full text-xs border-none cursor-pointer disabled:opacity-50';
const SMALL =
  'bg-[#dce3e0] hover:bg-[#cdd7d3] text-[#253835] font-bold px-3 py-1.5 rounded-full text-[11px] border-none cursor-pointer whitespace-nowrap';

export type Verdict = 'real' | 'false_alarm' | 'undone';
const LABEL: Record<Verdict, string> = { real: 'Real threat', false_alarm: 'False alarm', undone: 'Undo' };
export const STATUS_LABEL: Record<AnomalyEvent['status'], string> = {
  UNREVIEWED: 'Not reviewed',
  CONFIRMED: 'Real threat',
  MITIGATED: 'Mitigated',
  DISMISSED: 'False alarm',
};

const times = (n: number) => (n === 1 ? 'once' : `${n} times`);
const isOwnDetector = (id: string) => /^(bcn|beh|hny)-/.test(id);

export const FeedbackButtons: React.FC<{ alert: AnomalyEvent; onChoose: (verdict: Verdict) => void }> = ({ alert, onChoose }) => (
  <div className="flex flex-col items-start gap-1.5 mt-2">
    {(alert.status === 'UNREVIEWED' ? (['real', 'false_alarm'] as const) : (['undone'] as const)).map((v) => (
      <button key={v} type="button" className={SMALL} onClick={() => onChoose(v)}>
        {LABEL[v]}
      </button>
    ))}
  </div>
);

/** Says why an alert is further down, so nobody has to guess. */
export const FeedbackNote: React.FC<{ alert: AnomalyEvent }> = ({ alert }) => {
  const f = alert.feedback;
  if (!f || alert.status !== 'UNREVIEWED') return null;
  if (f.lowered) {
    return (
      <small className="block mt-1 text-[11px] text-[#5a716e]">
        Moved down: this kind of alert from {alert.ip} was marked as a false alarm {times(f.falseAlarms)} before.
      </small>
    );
  }
  if (f.real > 0) {
    return (
      <small className="block mt-1 text-[11px] font-bold text-[#b53a3a]">
        This kind of alert from {alert.ip} was a real threat {times(f.real)} before.
      </small>
    );
  }
  return null;
};

interface FormProps {
  alert: AnomalyEvent;
  verdict: Verdict;
  onClose: () => void;
  onSaved: (message: string) => void;
}

export const FeedbackForm: React.FC<FormProps> = ({ alert, verdict, onClose, onSaved }) => {
  const [actor, setActor] = useState(() => sessionStorage.getItem(NAME_KEY) || '');
  const [note, setNote] = useState('');
  const [similar, setSimilar] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await apiPost(`/api/anomalies/${encodeURIComponent(alert.id)}/feedback`, {
        verdict,
        expected: alert.status,
        similar,
        actor: actor.trim(),
        note: note.trim(),
      });
      const body = await res.json();
      if (!res.ok) return setError(body.error || 'Not saved.');
      sessionStorage.setItem(NAME_KEY, actor.trim());
      onSaved(`Saved for ${body.changed} alert${body.changed === 1 ? '' : 's'}`);
    } catch {
      setError('Not saved: server not reachable.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="bg-[#f7faf9] border border-[#d4deda] rounded-2xl p-4 flex flex-col gap-3 max-w-xl">
      <b className="text-sm text-[#253835]">
        {verdict === 'undone' ? 'Undo the answer for this alert' : `Mark as: ${LABEL[verdict]}`}
      </b>
      {verdict === 'false_alarm' && (
        <p className="m-0 text-[#5a716e]">
          {isOwnDetector(alert.id)
            ? 'Other alerts of this kind keep their place, because each one can have a different cause.'
            : 'Similar alerts from the same address will move down the list. They stay visible.'}
        </p>
      )}
      <label>
        Your name
        <input required maxLength={80} className={FIELD} value={actor} onChange={(e) => setActor(e.target.value)} />
      </label>
      <label>
        {verdict === 'false_alarm' ? 'Why is it harmless?' : 'Reason (optional)'}
        <input
          required={verdict === 'false_alarm'}
          maxLength={4000}
          className={FIELD}
          value={note}
          onChange={(e) => setNote(e.target.value)}
        />
      </label>
      {!isOwnDetector(alert.id) && (
        <label className="flex items-start gap-2">
          <input type="checkbox" checked={similar} onChange={(e) => setSimilar(e.target.checked)} />
          <span>
            Do the same for every alert "{alert.event}" from {alert.ip} that is now "{STATUS_LABEL[alert.status]}"
          </span>
        </label>
      )}
      {error && (
        <p role="alert" className="m-0 font-bold text-[#b53a3a]">
          {error}
        </p>
      )}
      <div className="flex gap-2">
        <button type="submit" className={PRIMARY} disabled={busy}>
          {busy ? 'Saving…' : 'Save'}
        </button>
        <button type="button" className={SMALL} onClick={onClose}>
          Cancel
        </button>
      </div>
    </form>
  );
};

/** How often each kind of alert was right. `version` changes after every save. */
export const FeedbackScores: React.FC<{ version: number }> = ({ version }) => {
  const [data, setData] = useState<AlertFeedbackOverview | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await apiGet('/api/alert-feedback');
      const body = await res.json();
      if (res.ok) setData(body);
      setError(res.ok ? null : body.error || 'The scores could not be loaded.');
    } catch {
      setError('The scores could not be loaded: server not reachable.');
    }
  }, []);

  useEffect(() => {
    void load();
    window.addEventListener(TOKEN_SAVED_EVENT, load);
    return () => window.removeEventListener(TOKEN_SAVED_EVENT, load);
  }, [load, version]);

  return (
    <section className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm text-xs text-[#253835]">
      <h2 className="font-display text-base font-extrabold m-0">How accurate are the alerts?</h2>
      <p className="text-[#6c8582] mt-1 mb-4">
        Counted from reviewed alerts only. Alerts nobody has reviewed yet are not included.
      </p>
      {(error || data?.error) && <p className="font-bold text-[#b53a3a] m-0 mb-3">{error || data?.error}</p>}
      {data?.scores.length === 0 && <p className="m-0">No alert has been reviewed yet.</p>}
      <ul className="list-none p-0 m-0 flex flex-col gap-3">
        {data?.scores.map((s) => {
          const total = s.falseAlarms + s.real;
          return (
            <li key={s.event}>
              <div className="flex justify-between gap-4">
                <b>{s.event}</b>
                <span className="whitespace-nowrap">
                  {s.falseAlarms} of {total} false alarm{total === 1 ? '' : 's'}
                </span>
              </div>
              <div className="h-2 rounded-full bg-[#d94b4b] overflow-hidden mt-1" aria-hidden="true">
                <div className="h-full bg-[#9cb1ae]" style={{ width: `${(s.falseAlarms / total) * 100}%` }} />
              </div>
            </li>
          );
        })}
      </ul>
      {data && data.scores.length > 0 && (
        <p className="text-[#6c8582] mt-2 mb-0">Grey: false alarms. Red: real threats.</p>
      )}
      {data && data.recent.length > 0 && (
        <details className="mt-4">
          <summary className="cursor-pointer font-bold">Latest answers</summary>
          <ul className="pl-4 mt-2 mb-0 list-disc flex flex-col gap-1">
            {data.recent.map((r) => (
              <li key={`${r.at}${r.event}`}>
                <b>{r.verdict === 'undone' ? 'Undone' : LABEL[r.verdict]}</b>: {r.event}
                {r.alerts > 1 ? ` (${r.alerts} alerts)` : ''}, {r.actor}, {new Date(r.at).toLocaleString()}
                {r.note && `: "${r.note}"`}
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
};
