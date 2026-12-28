import { useCallback, useEffect, useRef, useState } from 'react';
import { apiGet, hasAccessToken, TOKEN_SAVED_EVENT } from './api';
import type { AnomalyEvent, LiveTelemetry, SuricataWatcherStatus } from '../types';

const REFRESH_MS = 5000;

export interface LiveState {
  telemetry: LiveTelemetry | null;
  sensor: SuricataWatcherStatus | null;
  anomalies: AnomalyEvent[];
  /** Set when the data could not be loaded, so the UI never presents a failure as "no threats". */
  error: string | null;
  loaded: boolean;
  /** The access token is missing or was refused. */
  locked: boolean;
}

const LOCKED: LiveState = { telemetry: null, sensor: null, anomalies: [], error: 'Enter the access token to see live data.', loaded: true, locked: true };

/** Polls stored Suricata data while enabled. */
export function useLiveTelemetry(enabled: boolean) {
  const [state, setState] = useState<LiveState>({
    telemetry: null,
    sensor: null,
    anomalies: [],
    error: null,
    loaded: false,
    locked: false,
  });
  const latestRequest = useRef(0);

  const refresh = useCallback(async () => {
    const request = ++latestRequest.current;
    if (!hasAccessToken()) return setState(LOCKED);
    try {
      const [liveRes, alertRes] = await Promise.all([
        apiGet('/api/telemetry/live'),
        apiGet('/api/anomalies?source=suricata_eve'),
      ]);
      const [live, alerts] = await Promise.all([liveRes.json(), alertRes.json()]);
      if (request !== latestRequest.current) return;
      if (liveRes.status === 401 || alertRes.status === 401) return setState(LOCKED);
      const failed = !liveRes.ok ? live : !alertRes.ok ? alerts : null;
      setState((prev) => ({
        telemetry: live.telemetry ?? null,
        sensor: live.sensor ?? null,
        anomalies: alertRes.ok ? alerts.anomalies : prev.anomalies,
        error: failed ? failed.persistence?.error || failed.error || 'The database could not be read.' : null,
        loaded: true,
        locked: false,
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
    const reload = () => void refresh();
    window.addEventListener(TOKEN_SAVED_EVENT, reload);
    return () => {
      clearInterval(timer);
      window.removeEventListener(TOKEN_SAVED_EVENT, reload);
    };
  }, [enabled, refresh]);

  return { ...state, refresh };
}
