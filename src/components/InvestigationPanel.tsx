import React, { useCallback, useEffect, useRef, useState } from 'react';
import { ClipboardList, Loader2 } from 'lucide-react';
import { apiGet, apiPost, requestAccessToken, TOKEN_SAVED_EVENT } from '../lib/api';
import { ResponseSection } from './ResponseSection';
import type { AttackIncident, EvidenceItem, IncidentActivity, Investigation } from '../types';

const NAME_KEY = 'cyberorbit-analyst-name';
const STATUSES: Array<AttackIncident['status']> = ['OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED'];
const OUTCOMES: Record<string, string> = {
  confirmed_attack: 'Confirmed attack',
  false_alarm: 'False alarm',
  harmless: 'Real but harmless',
  undetermined: 'Could not be determined',
};
const ORIGINS: Record<string, string> = {
  suricata_eve: 'Suricata alert',
  behavior_model: 'Behavior model',
  check_in_timing: 'Check-in timing',
  honeypot: 'Honeypot',
  simulated: 'Simulated',
  manual: 'Entered by hand',
};

const FIELD = 'w-full border border-[#d4deda] bg-white text-[#253835] p-2 rounded-xl text-xs';
const PRIMARY =
  'bg-[#d49b28] hover:bg-[#b8821a] text-white font-bold px-4 py-2 rounded-full text-xs border-none cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed';
const SMALL =
  'bg-[#dce3e0] text-[#253835] font-bold px-2.5 py-1 rounded-full text-[11px] border-none cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed';
const HEADING = 'text-xs font-extrabold text-[#253835] mt-5 mb-2';

/** Latest entry per key wins, because history is only ever added to. */
function latest(activity: IncidentActivity[], kind: IncidentActivity['kind'], keyOf: (a: IncidentActivity) => string) {
  const out = new Map<string, IncidentActivity>();
  for (const a of activity) if (a.kind === kind) out.set(keyOf(a), a);
  return out;
}

function describe(a: IncidentActivity): string {
  const d = a.details;
  switch (a.kind) {
    case 'status':
      return `Status ${d.from} → ${d.to}${d.outcome ? ` · ${OUTCOMES[d.outcome] ?? d.outcome}` : ''}`;
    case 'note':
      return d.type === 'observation' ? 'Observation' : 'Hypothesis (not proven)';
    case 'evidence':
      return d.mark === 'supports'
        ? 'Marked an alert as key evidence'
        : d.mark === 'not_relevant'
        ? 'Marked an alert as not relevant'
        : 'Removed the mark from an alert';
    case 'mitre':
      return `${d.decision === 'accepted' ? 'Accepted' : 'Rejected'} ${d.techniqueId} ${d.techniqueName}`;
    case 'response': {
      const words = { approved: 'Approved', declined: 'Declined', ended: 'Ended', done: 'Done', failed: 'Failed' } as Record<string, string>;
      return `${words[d.decision ?? ''] ?? 'Response'}: ${d.title}${d.simulated ? ' (simulation)' : d.action === 'block_address' ? ' (real block)' : ''}`;
    }
    case 'merged':
      return d.from ? `Incident ${d.from} was merged into this one` : `Merged into ${d.into}`;
  }
}

interface Props {
  incident: AttackIncident;
  onStatusChanged: (id: string, status: AttackIncident['status']) => void;
}

/** Remount with key={incident.id}, so drafts never move to another incident. */
export const InvestigationPanel: React.FC<Props> = ({ incident, onStatusChanged }) => {
  const [data, setData] = useState<Investigation | null>(null);
  const [needsToken, setNeedsToken] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [actor, setActor] = useState(() => sessionStorage.getItem(NAME_KEY) || '');
  const [cited, setCited] = useState<string[]>([]);
  const [status, setStatus] = useState(incident.status);
  const [outcome, setOutcome] = useState('');
  const [reason, setReason] = useState('');
  const [note, setNote] = useState('');
  const [noteType, setNoteType] = useState<'observation' | 'hypothesis'>('hypothesis');
  const [technique, setTechnique] = useState('');
  const [techniqueReason, setTechniqueReason] = useState('');
  const [open, setOpen] = useState<string | null>(null);
  const alive = useRef(true);

  useEffect(() => {
    if (notice !== 'Saved.') return; // warnings and errors stay until closed
    const timer = setTimeout(() => setNotice(null), 4000);
    return () => clearTimeout(timer);
  }, [notice]);

  const url = `/api/incidents/${encodeURIComponent(incident.id)}`;

  const load = useCallback(async () => {
    try {
      const res = await apiGet(`${url}/investigation`);
      const body = await res.json();
      if (!alive.current) return;
      setNeedsToken(res.status === 401);
      if (res.ok) {
        setData(body);
        setStatus(body.status);
        setError(null);
      } else if (res.status !== 401) {
        setError(body.error || 'The investigation could not be loaded.');
      }
    } catch {
      if (alive.current) setError('The investigation could not be loaded: server not reachable.');
    }
  }, [url]);

  useEffect(() => {
    alive.current = true;
    load();
    window.addEventListener(TOKEN_SAVED_EVENT, load);
    return () => {
      alive.current = false;
      window.removeEventListener(TOKEN_SAVED_EVENT, load);
    };
  }, [load]);

  /** Returns true only when the server confirmed the save, so drafts are kept on failure. */
  const save = async (path: string, body: Record<string, unknown>): Promise<boolean> => {
    if (!actor.trim()) {
      setError('Enter your name first. It is saved with every entry.');
      return false;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiPost(path.startsWith('/') ? path : `${url}/${path}`, { ...body, actor: actor.trim() });
      const answer = await res.json();
      if (!res.ok) {
        await load(); // someone else may have changed it; load() clears the message, so set it after
        setError(answer.error || 'Not saved.');
        return false;
      }
      sessionStorage.setItem(NAME_KEY, actor.trim());
      if (path === 'status') onStatusChanged(incident.id, answer.status);
      setNotice(answer.warning || 'Saved.');
      await load();
      return true;
    } catch {
      setError('Not saved: server not reachable.');
      return false;
    } finally {
      setBusy(false);
    }
  };

  const activity = data?.history.activity ?? [];
  const marks = latest(activity, 'evidence', (a) => a.details.evidenceIds?.[0] ?? '');
  const decisions = latest(activity, 'mitre', (a) => `${a.details.techniqueId}|${a.details.tactic}`);
  const ready = Boolean(data?.history.available);
  const titleOf = (id: string) => data?.evidence.find((e) => e.id === id)?.title ?? id;

  const automatic = incident.mitreTechniques.map((m) => ({ ...m, key: `${m.techniqueId}|${m.tactic}` }));
  const added = [...decisions.entries()]
    .filter(([key, d]) => d.details.decision === 'accepted' && !automatic.some((m) => m.key === key))
    .map(([, d]) => d);

  const markEvidence = (e: EvidenceItem, mark: 'supports' | 'not_relevant' | 'unmarked') => {
    let why = '';
    if (mark === 'not_relevant') {
      why = window.prompt('Why is this alert not relevant? The reason is saved in the history.')?.trim() || '';
      if (!why) return;
    }
    save('evidence', { eventId: e.id, mark, note: why });
  };

  const rejectTechnique = (techniqueId: string, tactic: string) => {
    const why = window.prompt(`Why does ${techniqueId} not fit? The reason is saved in the history.`)?.trim();
    if (why) save('techniques', { techniqueId, tactic, decision: 'rejected', note: why });
  };

  return (
    <section
      aria-labelledby="investigation-title"
      className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm text-xs text-[#253835]"
    >
      <h4
        id="investigation-title"
        className="font-display text-base font-extrabold flex items-center gap-2 mt-0 mb-3"
      >
        <ClipboardList className="w-4 h-4 text-[#d49b28]" />
        <span>Investigation</span>
      </h4>

      {(error || notice) && (
        // Fixed, because the buttons that cause a message can be far below the top of the panel.
        <div
          role={error ? 'alert' : 'status'}
          className={`fixed top-4 right-4 z-40 max-w-sm rounded-xl px-4 py-3 font-bold border shadow-lg flex items-start gap-3 ${
            error
              ? 'bg-[#fde8e8] border-[#d94b4b]/40 text-[#7a1f1f]'
              : 'bg-[#e8f5e9] border-[#2d9d78]/40 text-[#1f5f49]'
          }`}
        >
          <span>{error || notice}</span>
          <button
            type="button"
            className={SMALL}
            onClick={() => {
              setError(null);
              setNotice(null);
            }}
          >
            Close
          </button>
        </div>
      )}

      {needsToken ? (
        <p className="m-0">
          Notes and raw records are only shown with the access token.{' '}
          <button type="button" className={SMALL} onClick={requestAccessToken}>
            Enter access token
          </button>
        </p>
      ) : !data ? (
        !error && (
          <p className="m-0 flex items-center gap-2">
            <Loader2 className="w-4 h-4 animate-spin" /> Loading evidence and history…
          </p>
        )
      ) : (
        <>
          {!ready && (
            <p role="alert" className="font-bold text-[#b53a3a] mt-0">
              {data.history.error}
            </p>
          )}

          <label className="block font-bold max-w-xs">
            Your name
            <input
              className={`${FIELD} mt-1 font-normal`}
              maxLength={80}
              value={actor}
              onChange={(e) => setActor(e.target.value)}
            />
          </label>

          <h5 className={HEADING}>Status: {data.status}</h5>
          <form
            className="grid grid-cols-1 md:grid-cols-2 gap-2"
            onSubmit={async (e) => {
              e.preventDefault();
              const body = { status, expected: data.status, note: reason, ...(status === 'RESOLVED' ? { outcome } : {}) };
              if (await save('status', body)) {
                setReason('');
                setOutcome('');
              }
            }}
          >
            <select
              aria-label="New status"
              className={FIELD}
              value={status}
              onChange={(e) => setStatus(e.target.value as AttackIncident['status'])}
            >
              {STATUSES.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
            {status === 'RESOLVED' && (
              <select
                required
                aria-label="Outcome"
                className={FIELD}
                value={outcome}
                onChange={(e) => setOutcome(e.target.value)}
              >
                <option value="">Choose the outcome…</option>
                {Object.entries(OUTCOMES).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </select>
            )}
            <input
              required
              maxLength={4000}
              aria-label="Reason for the change"
              placeholder="Reason for the change"
              className={`${FIELD} md:col-span-2`}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
            <div>
              <button type="submit" className={PRIMARY} disabled={busy || status === data.status}>
                Change status
              </button>
            </div>
          </form>

          <h5 className={HEADING}>
            Evidence ({data.evidence.length}
            {data.evidenceTotal > data.evidence.length ? ` newest of ${data.evidenceTotal}` : ''})
          </h5>
          <p className="text-[#5a716e] mt-0 mb-2">
            Tick alerts to cite them in a note or a MITRE technique. {cited.length} ticked.
          </p>
          <ul className="list-none p-0 m-0 flex flex-col gap-2 max-h-[420px] overflow-y-auto">
            {data.evidence.map((e) => {
              const mark = marks.get(e.id)?.details.mark;
              return (
                <li key={e.id} className="bg-[#f7faf9] border border-[#d4deda] rounded-2xl p-3">
                  <label className="flex items-start gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      className="mt-0.5"
                      checked={cited.includes(e.id)}
                      onChange={() =>
                        setCited((c) => (c.includes(e.id) ? c.filter((id) => id !== e.id) : [...c, e.id]))
                      }
                    />
                    <span>
                      <b>{e.title}</b>
                      {mark === 'supports' && <b className="text-[#1f5f49]"> · Key evidence</b>}
                      {mark === 'not_relevant' && <b className="text-[#b53a3a]"> · Not relevant</b>}
                      <span className="block font-mono-code text-[11px] text-[#5a716e]">
                        {new Date(e.observedAt).toLocaleString()} · {e.sourceIp}
                        {e.sourcePort ? `:${e.sourcePort}` : ''} → {e.target}
                        {e.targetPort ? `:${e.targetPort}` : ''} {e.proto ?? ''} · {ORIGINS[e.origin] ?? e.origin}
                        {e.signatureId ? ` · SID ${e.signatureId}` : ''}
                      </span>
                      <span className="block mt-1 break-words">{e.summary}</span>
                    </span>
                  </label>
                  <div className="flex flex-wrap gap-1.5 mt-2 pl-5">
                    <button
                      type="button"
                      className={SMALL}
                      disabled={busy || !ready}
                      onClick={() => markEvidence(e, mark === 'supports' ? 'unmarked' : 'supports')}
                    >
                      {mark === 'supports' ? 'Remove mark' : 'Key evidence'}
                    </button>
                    <button
                      type="button"
                      className={SMALL}
                      disabled={busy || !ready}
                      onClick={() => markEvidence(e, mark === 'not_relevant' ? 'unmarked' : 'not_relevant')}
                    >
                      {mark === 'not_relevant' ? 'Remove mark' : 'Not relevant'}
                    </button>
                    <button
                      type="button"
                      className={SMALL}
                      aria-expanded={open === e.id}
                      onClick={() => setOpen(open === e.id ? null : e.id)}
                    >
                      {open === e.id ? 'Hide record' : 'Show record'}
                    </button>
                  </div>
                  {open === e.id && (
                    <div className="mt-2 pl-5">
                      <b>Same connection:</b>{' '}
                      {e.related.length === 0 && 'no other Suricata records found.'}
                      <ul className="m-0 pl-4">
                        {e.related.map((r) => (
                          <li key={r.id} className="break-words">
                            {new Date(r.timestamp).toLocaleTimeString()} {r.eventType}: {r.summary}
                          </li>
                        ))}
                      </ul>
                      {e.rawRecord ? (
                        <pre className="bg-[#253835] text-white p-3 rounded-xl text-[11px] font-mono-code overflow-auto max-h-64 mb-0">
                          {JSON.stringify(e.rawRecord, null, 2)}
                        </pre>
                      ) : (
                        <p className="mb-0">
                          {e.origin === 'behavior_model' || e.origin === 'check_in_timing'
                            ? 'This alert summarizes many connections, so it has no single Suricata record.'
                            : 'No original Suricata record is stored for this alert.'}
                        </p>
                      )}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>

          <h5 className={HEADING}>MITRE ATT&CK</h5>
          {automatic.length + added.length === 0 && (
            <p className="m-0 mb-2">No technique is supported by the evidence so far.</p>
          )}
          <ul className="m-0 pl-4 flex flex-col gap-1.5">
            {automatic.map((m) => {
              const decision = decisions.get(m.key);
              const rejected = decision?.details.decision === 'rejected';
              return (
                <li key={m.key}>
                  <span className={rejected ? 'line-through' : ''}>
                    <b className="font-mono-code">{m.techniqueId}</b> {m.techniqueName} ({m.tactic})
                  </span>{' '}
                  <span className="text-[#5a716e]">
                    {m.basis === 'rule_metadata' ? 'Strong' : 'Moderate'} automatic basis
                    {m.evidence ? `: ${m.evidence}` : ''}.{' '}
                    {decision
                      ? `${rejected ? 'Rejected' : 'Accepted'} by ${decision.actor}: ${decision.note}`
                      : 'Not reviewed yet.'}
                  </span>{' '}
                  {!rejected && (
                    <button
                      type="button"
                      className={SMALL}
                      disabled={busy || !ready}
                      onClick={() => rejectTechnique(m.techniqueId, m.tactic)}
                    >
                      Reject
                    </button>
                  )}
                </li>
              );
            })}
            {added.map((d) => (
              <li key={d.id}>
                <b className="font-mono-code">{d.details.techniqueId}</b> {d.details.techniqueName} ({d.details.tactic}){' '}
                <span className="text-[#5a716e]">
                  Added by {d.actor}, citing {d.details.evidenceIds?.length ?? 0} alert(s): {d.note}
                </span>{' '}
                <button
                  type="button"
                  className={SMALL}
                  disabled={busy || !ready}
                  onClick={() => rejectTechnique(d.details.techniqueId!, d.details.tactic!)}
                >
                  Reject
                </button>
              </li>
            ))}
          </ul>
          <form
            className="grid grid-cols-1 md:grid-cols-2 gap-2 mt-2"
            onSubmit={async (e) => {
              e.preventDefault();
              const [techniqueId, tactic] = technique.split('|');
              const body = { techniqueId, tactic, decision: 'accepted', note: techniqueReason, evidenceIds: cited };
              if (await save('techniques', body)) {
                setTechnique('');
                setTechniqueReason('');
                setCited([]);
              }
            }}
          >
            <select
              required
              aria-label="Technique to accept or add"
              className={FIELD}
              value={technique}
              onChange={(e) => setTechnique(e.target.value)}
            >
              <option value="">Accept or add a technique…</option>
              {automatic.length > 0 && (
                <optgroup label="Found automatically">
                  {automatic.map((m) => (
                    <option key={m.key} value={m.key}>
                      {m.techniqueId} {m.techniqueName} ({m.tactic})
                    </option>
                  ))}
                </optgroup>
              )}
              <optgroup label="All techniques">
                {data.techniques
                  .map((t) => ({ ...t, key: `${t.techniqueId}|${t.tactic}` }))
                  .filter((t) => !automatic.some((m) => m.key === t.key))
                  .map((t) => (
                    <option key={t.key} value={t.key}>
                      {t.techniqueId} {t.techniqueName} ({t.tactic})
                    </option>
                  ))}
              </optgroup>
            </select>
            <input
              required
              maxLength={4000}
              aria-label="How the evidence shows this technique"
              placeholder="How does the evidence show it?"
              className={FIELD}
              value={techniqueReason}
              onChange={(e) => setTechniqueReason(e.target.value)}
            />
            <div className="md:col-span-2">
              <button type="submit" className={PRIMARY} disabled={busy || !ready || cited.length === 0}>
                Save technique, citing {cited.length} alert(s)
              </button>
            </div>
          </form>

          {ready && <ResponseSection url={url} investigation={data} busy={busy} titleOf={titleOf} save={save} />}

          <h5 className={HEADING}>Add a note</h5>
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              if (await save('notes', { note, type: noteType, evidenceIds: cited })) {
                setNote('');
                setCited([]);
              }
            }}
          >
            <div className="flex flex-wrap gap-4 mb-2">
              <label>
                <input
                  type="radio"
                  name="note-type"
                  checked={noteType === 'hypothesis'}
                  onChange={() => setNoteType('hypothesis')}
                />{' '}
                Hypothesis: what I think happened
              </label>
              <label>
                <input
                  type="radio"
                  name="note-type"
                  checked={noteType === 'observation'}
                  onChange={() => setNoteType('observation')}
                />{' '}
                Observation: what the ticked alerts show
              </label>
            </div>
            <textarea
              required
              rows={3}
              maxLength={4000}
              aria-label="Note"
              className={FIELD}
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
            <button
              type="submit"
              className={`${PRIMARY} mt-1`}
              disabled={busy || !ready || (noteType === 'observation' && cited.length === 0)}
            >
              Save note, citing {cited.length} alert(s)
            </button>
          </form>

          <h5 className={HEADING}>Notes and history</h5>
          <p className="text-[#5a716e] mt-0 mb-2">
            Entries cannot be edited or deleted. To correct one, add a new note.
            {data.history.truncated && ' Only the newest entries are shown.'}
          </p>
          {ready && activity.length === 0 && <p className="m-0">Nothing recorded yet.</p>}
          <ol className="list-none p-0 m-0 flex flex-col gap-2">
            {[...activity].reverse().map((a) => (
              <li key={a.id} className="border-l-2 border-[#d49b28] pl-3">
                <b>{describe(a)}</b>
                <span className="text-[#5a716e]">
                  {' '}
                  · {a.actor} · {new Date(a.createdAt).toLocaleString()}
                  {a.incidentId !== incident.id && ` · from ${a.incidentId}`}
                </span>
                {a.note && <div className="whitespace-pre-wrap break-words">{a.note}</div>}
                {(a.details.evidenceIds?.length ?? 0) > 0 && (
                  <div className="text-[#5a716e]">Alerts: {a.details.evidenceIds!.map(titleOf).join('; ')}</div>
                )}
              </li>
            ))}
          </ol>
        </>
      )}
    </section>
  );
};
