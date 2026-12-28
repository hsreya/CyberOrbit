import React, { useCallback, useEffect, useState } from 'react';
import { apiGet, TOKEN_SAVED_EVENT } from '../lib/api';
import type { SensorGap, SensorHistory as History } from '../types';

const DAYS = 7;
const SHOWN = 3;
const WATCHING = '#1c8a63';
const LOSS = '#d49b28';
const SILENT = '#dce3e0';

/** Local midnight, some days from today. Works across clock changes. */
const midnight = (offset: number) => {
  const d = new Date();
  return new Date(d.getFullYear(), d.getMonth(), d.getDate() + offset).getTime();
};
const clock = (t: number) => new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
const day = (t: number) => new Date(t).toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' });
const moment = (t: number) => `${day(t)}, ${clock(t)}`;

function length(ms: number): string {
  const min = Math.max(1, Math.round(ms / 60_000));
  if (min < 60) return `${min} min`;
  const h = Math.floor(min / 60);
  if (h < 24) return min % 60 ? `${h} h ${min % 60} min` : `${h} h`;
  return h % 24 ? `${Math.floor(h / 24)} d ${h % 24} h` : `${h / 24} d`;
}

const REASON: Record<SensorGap['reason'], string> = {
  paused: 'Paused: the same Suricata went on afterwards. The computer was probably asleep.',
  stopped: 'Stopped: Suricata was started again afterwards. The computer, Ubuntu or Suricata was off.',
  unknown: 'The reason is not known.',
};

const Gap: React.FC<{ gap: SensorGap }> = ({ gap }) => {
  const from = Date.parse(gap.from);
  const to = gap.to ? Date.parse(gap.to) : null;
  const sameDay = to !== null && day(from) === day(to);
  return (
    <li>
      <b>
        {to === null ? `Since ${moment(from)}` : `${moment(from)} to ${sameDay ? clock(to) : moment(to)}`} (
        {length((to ?? Date.now()) - from)})
      </b>
      <br />
      {to === null ? 'Still going on.' : REASON[gap.reason]}
    </li>
  );
};

const Key: React.FC<{ color: string; border?: boolean; children: React.ReactNode }> = ({ color, border, children }) => (
  <span className="inline-flex items-center gap-1.5">
    <span
      aria-hidden="true"
      className="w-3 h-3 rounded-[3px]"
      style={{ background: color, border: border ? '1px dashed #9cb1ae' : undefined }}
    />
    {children}
  </span>
);

/** Shows when the sensor was watching, because an empty alert list means nothing for the rest of the time. */
export const SensorHistory: React.FC = () => {
  const [data, setData] = useState<History | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tip, setTip] = useState<{ row: number; x: number; text: string } | null>(null);

  const load = useCallback(async () => {
    try {
      const since = new Date(midnight(1 - DAYS)).toISOString();
      const res = await apiGet(`/api/sensor/history?since=${encodeURIComponent(since)}`);
      const body = await res.json().catch(() => null);
      if (res.ok && body) setData(body);
      setError(
        res.ok && body ? null
          : res.status === 401 ? 'Enter the access token to see this.'
          : body?.error || 'The sensor history could not be loaded.'
      );
    } catch {
      setError('The sensor history could not be loaded: server not reachable.');
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = setInterval(load, 60_000);
    window.addEventListener(TOKEN_SAVED_EVENT, load);
    return () => {
      clearInterval(timer);
      window.removeEventListener(TOKEN_SAVED_EVENT, load);
    };
  }, [load]);

  const first = data ? Date.parse(data.from) : 0;
  const last = data ? Date.parse(data.to) : 0;
  const periods = data?.periods.map((p) => ({ from: Date.parse(p.from), to: Date.parse(p.to), dropped: p.packetsDropped })) ?? [];
  const open = data?.gaps.find((g) => g.to === null);
  const dropped = periods.reduce((sum, p) => sum + p.dropped, 0);
  const problem = error || data?.error;

  const describe = (t: number): string => {
    if (t > last) return `${clock(t)}: still to come`;
    if (t < first) return `${clock(t)}: no record`;
    const p = periods.find((x) => t >= x.from && t <= x.to);
    if (p) {
      return `Watching ${clock(p.from)} to ${clock(p.to)}${p.dropped ? `, ${p.dropped.toLocaleString()} packets missed` : ''}`;
    }
    const g = data?.gaps.find((x) => t >= Date.parse(x.from) && t <= (x.to ? Date.parse(x.to) : last));
    if (!g) return `${clock(t)}: short break`;
    return `Not watching ${moment(Date.parse(g.from))} to ${g.to ? moment(Date.parse(g.to)) : 'now'}`;
  };

  const rows = Array.from({ length: DAYS }, (_, i) => {
    const start = midnight(i + 1 - DAYS);
    const end = midnight(i + 2 - DAYS);
    const knownFrom = Math.max(start, first);
    const knownTo = Math.min(end, last);
    const known = Math.max(0, knownTo - knownFrom);
    const inside = periods.filter((p) => p.to >= knownFrom && p.from <= knownTo && known > 0);
    const watched = inside.reduce((sum, p) => sum + Math.max(0, Math.min(p.to, knownTo) - Math.max(p.from, knownFrom)), 0);
    return { start, end, knownFrom, known, inside, watched };
  });

  return (
    <section className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm text-xs text-[#253835]">
      <h2 className="font-display text-base font-extrabold m-0">When was the sensor watching?</h2>
      <p className="text-[#5a716e] mt-1 mb-4">
        An empty alert list only means something for the time in which the sensor was watching.
      </p>
      {problem && <p className="font-bold text-[#b53a3a] m-0">{problem}</p>}
      {!problem && data?.available && data.watchedPercent === null && <p className="m-0">Nothing recorded yet.</p>}
      {!problem && data?.available && data.watchedPercent !== null && (
        <>
          <p className="m-0 mb-1 flex items-baseline gap-2 flex-wrap">
            <span className="font-display text-3xl font-extrabold">
              {data.watchedPercent === 0 ? 'Under 1' : data.watchedPercent}%
            </span>
            <span>of the time since {moment(first)}</span>
          </p>
          {open && (
            <p role="status" className="font-bold text-[#b53a3a] m-0 mb-2">
              Nothing recorded since {moment(Date.parse(open.from))}. Attacks may be missed right now.
            </p>
          )}
          {dropped > 0 && (
            <p className="font-bold m-0 mb-2">Suricata was too busy for {dropped.toLocaleString()} packets, so it did not check them.</p>
          )}

          <div className="grid grid-cols-[76px_1fr_44px] gap-x-3 gap-y-1.5 items-center mt-4">
            {rows.map((r, i) => {
              const at = (t: number) => ((t - r.start) / (r.end - r.start)) * 100;
              const share = r.known > 0 ? Math.floor((r.watched / r.known) * 100) : null;
              return (
                <React.Fragment key={r.start}>
                  <span className="whitespace-nowrap">{i === DAYS - 1 ? 'Today' : day(r.start)}</span>
                  <div
                    className="relative h-6"
                    onPointerMove={(e) => {
                      const box = e.currentTarget.getBoundingClientRect();
                      const x = Math.min(1, Math.max(0, (e.clientX - box.left) / box.width));
                      setTip({ row: i, x: x * 100, text: describe(r.start + x * (r.end - r.start)) });
                    }}
                    onPointerLeave={() => setTip(null)}
                  >
                    <div className="absolute inset-0 rounded-[4px] border border-dashed border-[#c3d0cc]" />
                    {r.known > 0 && (
                      <div
                        className="absolute inset-y-0 rounded-[4px]"
                        style={{ left: `${at(r.knownFrom)}%`, width: `${(r.known / (r.end - r.start)) * 100}%`, background: SILENT }}
                      />
                    )}
                    {r.inside.map((p) => {
                      const from = Math.max(p.from, r.start);
                      return (
                        <div
                          key={p.from}
                          className="absolute inset-y-0 rounded-[2px] min-w-[2px]"
                          style={{
                            left: `${at(from)}%`,
                            width: `${at(Math.min(p.to, r.end)) - at(from)}%`,
                            background: p.dropped ? LOSS : WATCHING,
                          }}
                        />
                      );
                    })}
                    {tip?.row === i && (
                      <>
                        <div className="absolute -inset-y-0.5 w-px bg-[#253835] pointer-events-none" style={{ left: `${tip.x}%` }} />
                        <div
                          className="absolute bottom-full mb-1.5 z-10 bg-[#253835] text-white rounded-lg px-2.5 py-1.5 whitespace-nowrap pointer-events-none"
                          style={tip.x < 50 ? { left: `${tip.x}%` } : { right: `${100 - tip.x}%` }}
                        >
                          {tip.text}
                        </div>
                      </>
                    )}
                  </div>
                  <span className="text-right tabular-nums">
                    {share === null ? '–' : share === 0 && r.watched > 0 ? '<1%' : `${share}%`}
                  </span>
                </React.Fragment>
              );
            })}
            <span />
            <div className="flex justify-between text-[11px] text-[#5a716e]" aria-hidden="true">
              {['00:00', '06:00', '12:00', '18:00', '24:00'].map((t) => <span key={t}>{t}</span>)}
            </div>
            <span />
          </div>

          <p className="flex flex-wrap gap-x-4 gap-y-1 mt-3 mb-0">
            <Key color={WATCHING}>Watching</Key>
            {dropped > 0 && <Key color={LOSS}>Watching, but missed packets</Key>}
            <Key color={SILENT}>Not watching</Key>
            <Key color="transparent" border>No record</Key>
          </p>

          {data.gaps.length > 0 && (
            <>
              <h3 className="text-xs font-bold mt-5 mb-1">Latest times without protection</h3>
              <p className="text-[#5a716e] m-0">Attacks on your network in these times would not have been seen.</p>
              <ul className="pl-4 mt-2 mb-0 list-disc flex flex-col gap-1.5">
                {data.gaps.slice(0, SHOWN).map((g) => <Gap key={g.from} gap={g} />)}
              </ul>
              {data.gaps.length > SHOWN && (
                <details className="mt-2">
                  <summary className="cursor-pointer font-bold">Show {data.gaps.length - SHOWN} more</summary>
                  <ul className="pl-4 mt-2 mb-0 list-disc flex flex-col gap-1.5">
                    {data.gaps.slice(SHOWN).map((g) => <Gap key={g.from} gap={g} />)}
                  </ul>
                </details>
              )}
            </>
          )}
        </>
      )}
    </section>
  );
};
