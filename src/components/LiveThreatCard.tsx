import React from 'react';
import type { AnomalyEvent } from '../types';

const RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 } as const;

/** Shows the most severe stored alert that nobody has reviewed yet. */
export const LiveThreatCard: React.FC<{ anomalies: AnomalyEvent[]; unavailable: boolean }> = ({
  anomalies,
  unavailable,
}) => {
  const top = anomalies
    .filter((a) => a.status === 'UNREVIEWED')
    // Alerts that analysts called false alarms before come last, whatever their severity.
    .sort((a, b) => Number(a.feedback?.lowered ?? false) - Number(b.feedback?.lowered ?? false) || RANK[b.severity] - RANK[a.severity])[0];

  return (
    <div className="bg-[#334d4a] text-white rounded-[32px] p-6 shadow-xl flex flex-col gap-4 border border-white/10 h-full">
      <div className="text-[10px] font-bold tracking-widest text-[#d49b28] uppercase">
        Top Unreviewed Alert
      </div>
      {top ? (
        <>
          <h2 className="font-display text-lg font-extrabold m-0">{top.event}</h2>
          <dl className="grid grid-cols-2 gap-3 text-xs m-0">
            {[
              ['Severity', top.severity],
              ['Seen', top.observedAtIso ? new Date(top.observedAtIso).toLocaleString() : top.timestamp],
              ['Source', top.ip],
              ['Asset', top.asset],
            ].map(([label, value]) => (
              <div key={label}>
                <dt className="text-white/60 text-[10px] font-bold uppercase">{label}</dt>
                <dd className="m-0 font-mono-code font-bold break-all">{value}</dd>
              </div>
            ))}
          </dl>
          <p className="text-[11px] text-white/70 m-0 mt-auto">
            To respond, open its incident in Attack Replay. Response actions are simulated.
          </p>
        </>
      ) : (
        <p className="text-xs text-white/70 m-0">
          {unavailable ? 'Unknown, because alerts cannot be read right now.' : 'No stored alerts are waiting for review.'}
        </p>
      )}
    </div>
  );
};
