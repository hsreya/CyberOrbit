import { useCallback, useEffect, useRef, useState } from 'react';
import type { AnomalyEvent, LiveTelemetry, SuricataWatcherStatus } from '../types';

const REFRESH_MS = 5000;

export interface LiveState {
  telemetry: LiveTelemetry | null;
  sensor: SuricataWatcherStatus | null;
  anomalies: AnomalyEvent[];
  /** Set when the data could not be loaded, so the UI never presents a failure as "no threats". */
  error: string | null;
  loaded: boolean;
}

/** Polls stored Suricata data while enabled. */
export function useLiveTelemetry(enabled: boolean) {
  const [state, setState] = useState<LiveState>({
    telemetry: null,
    sensor: null,
    anomalies: [],
    error: null,
    loaded: false,
  });
  const latestRequest = useRef(0);

  const refresh = useCallback(async () => {
    const request = ++latestRequest.current;
    try {
      const [liveRes, alertRes] = await Promise.all([
        fetch('/api/telemetry/live'),
        fetch('/api/anomalies?source=suricata_eve'),
      ]);
      const [live, alerts] = await Promise.all([liveRes.json(), alertRes.json()]);
      if (request !== latestRequest.current) return;
      const failure = !liveRes.ok ? live.persistence : !alertRes.ok ? alerts.persistence : null;
      setState((prev) => ({
        telemetry: live.telemetry ?? null,
        sensor: live.sensor ?? null,
        anomalies: alertRes.ok ? alerts.anomalies : prev.anomalies,
        error: failure ? failure.error || 'The database could not be read.' : null,
        loaded: true,
      }));
    } catch {
      if (request !== latestRequest.current) return;
      setState((prev) => ({
        ...prev,
        telemetry: null,
        sensor: null,
        error: 'The CyberOrbit server could not be reached.',
        loaded: true,
      }));
    }
  }, []);

  useEffect(() => {
    if (!enabled) return;
    void refresh();
    const timer = setInterval(() => void refresh(), REFRESH_MS);
    return () => clearInterval(timer);
  }, [enabled, refresh]);

  return { ...state, refresh };
}
