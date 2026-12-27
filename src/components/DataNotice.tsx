import React from 'react';
import { AlertTriangle, CheckCircle2, FlaskConical, Loader2 } from 'lucide-react';
import type { LiveState } from '../lib/useLiveTelemetry';

const BASE = 'rounded-2xl px-4 py-3 mb-5 text-xs flex items-start gap-3 border';

export const DemoNotice: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <div className={`${BASE} bg-[#fdf3e1] border-[#d49b28]/50 text-[#6b4a0c]`}>
    <FlaskConical className="w-4 h-4 shrink-0" />
    <div>
      <b>Demo data.</b> {children}
    </div>
  </div>
);

/** States plainly whether an empty dashboard means "no alerts" or "we cannot see". */
export const SensorNotice: React.FC<{ live: LiveState }> = ({ live }) => {
  if (!live.loaded) {
    return (
      <div className={`${BASE} bg-white border-[#d4deda] text-[#6c8582]`}>
        <Loader2 className="w-4 h-4 shrink-0 animate-spin" />
        <div>Loading live data…</div>
      </div>
    );
  }

  const status = live.sensor?.status;
  if (live.error || status !== 'healthy') {
    const title = live.error
      ? 'Live data unavailable.'
      : status === 'degraded'
      ? 'Sensor degraded.'
      : status === 'unconfigured'
      ? 'No sensor configured.'
      : 'Sensor offline.';
    return (
      <div role="alert" className={`${BASE} bg-[#fde8e8] border-[#d94b4b]/40 text-[#7a1f1f]`}>
        <AlertTriangle className="w-4 h-4 shrink-0" />
        <div>
          <b>{title}</b> New threats may be missed, so an empty list does not mean the network is safe.
          <div className="mt-1 opacity-80">{live.error || live.sensor?.lastError}</div>
        </div>
      </div>
    );
  }

  const unreviewed = live.telemetry?.totals.unreviewedAlerts ?? 0;
  return (
    <div className={`${BASE} bg-[#e8f5e9] border-[#2d9d78]/40 text-[#1f5f49]`}>
      <CheckCircle2 className="w-4 h-4 shrink-0" />
      <div>
        <b>Sensor online.</b>{' '}
        {unreviewed === 0 ? 'No alerts waiting for review.' : `${unreviewed} alert(s) waiting for review.`}{' '}
        Covers traffic visible to Ubuntu (WSL2) only, not all Windows traffic.
      </div>
    </div>
  );
};
