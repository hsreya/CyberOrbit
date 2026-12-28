import React from 'react';
import { MetricsBar } from '../components/MetricsBar';
import { TrafficVelocityCard } from '../components/TrafficVelocityCard';
import { ThreatVectorRadar } from '../components/ThreatVectorRadar';
import { PriorityTriageStream } from '../components/PriorityTriageStream';
import { LiveThreatCard } from '../components/LiveThreatCard';
import { SensorHistory } from '../components/SensorHistory';
import { rateUnit } from '../lib/format';
import type { LiveState } from '../lib/useLiveTelemetry';
import { OrbitCopilotCard } from '../components/OrbitCopilotCard';
import { TrafficPoint, ThreatVector, AnomalyEvent, ChatMessage } from '../types';

interface OverviewViewProps {
  /** Live data, or null in demo mode. */
  live: LiveState | null;
  throughput: string;
  activeFlows: number;
  threatsCount: number;
  mitigatedCount: number;
  trafficData: TrafficPoint[];
  isLive: boolean;
  onToggleLive: () => void;
  threatVector: ThreatVector;
  onIsolateVector: () => void;
  anomalies: AnomalyEvent[];
  onReviewAnomaly: (id: string) => void;
  onAnalyzePayload: (anomaly: AnomalyEvent) => void;
  chatMessages: ChatMessage[];
  onSendMessage: (text: string) => void;
  isCopilotLoading: boolean;
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  live,
  throughput,
  activeFlows,
  threatsCount,
  mitigatedCount,
  trafficData,
  isLive,
  onToggleLive,
  threatVector,
  onIsolateVector,
  anomalies,
  onReviewAnomaly,
  onAnalyzePayload,
  chatMessages,
  onSendMessage,
  isCopilotLoading,
}) => {
  const telemetry = live?.telemetry;
  const bucketSeconds = (telemetry?.bucketMinutes ?? 5) * 60;
  const rates = telemetry?.series.map((b) => (b.bytes * 8) / bucketSeconds) ?? [];
  const { unit, divisor } = rateUnit(Math.max(0, ...rates));
  const averageRate = telemetry ? (telemetry.totals.bytes * 8) / (telemetry.windowMinutes * 60) : 0;
  const average = rateUnit(averageRate);
  const liveSeries: TrafficPoint[] =
    telemetry?.series.map((b, i) => ({
      time: new Date(b.start).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      throughputGbps: Number((rates[i] / divisor).toFixed(2)),
      activeFlows: b.flows,
      threatRequests: b.alerts,
      synPackets: 0,
    })) ?? [];

  return (
    <div className="flex flex-col gap-5">
      {/* Metrics Row */}
      <MetricsBar
        throughput={throughput}
        activeFlows={activeFlows}
        threatsCount={threatsCount}
        mitigatedCount={mitigatedCount}
        live={
          live && {
            throughput: telemetry ? (averageRate / average.divisor).toFixed(2) : null,
            unit: average.unit,
            activeFlows: live.sensor?.latestStats?.activeFlows ?? null,
            unreviewed: telemetry?.totals.unreviewedAlerts ?? null,
            reviewed: telemetry?.totals.reviewedAlerts ?? null,
            sensorStatus: live.locked ? 'locked' : live.error ? 'error' : live.sensor?.status ?? null,
            truncated: telemetry?.truncated ?? false,
          }
        }
      />

      {/* Row Main: Traffic Velocity + Threat Vector Radar */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2">
          <TrafficVelocityCard
            data={live ? liveSeries : trafficData}
            liveUnit={live ? unit : undefined}
            onToggleLive={onToggleLive}
            isLive={isLive}
          />
        </div>
        <div className="lg:col-span-1">
          {live ? (
            <LiveThreatCard anomalies={live.anomalies} unavailable={live.locked || Boolean(live.error)} />
          ) : (
            <ThreatVectorRadar vector={threatVector} onIsolateVector={onIsolateVector} />
          )}
        </div>
      </section>

      {live && <SensorHistory />}

      {/* Row Bottom: Priority Triage Stream + Orbit AI Copilot */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2">
          <PriorityTriageStream
            anomalies={anomalies}
            onReviewAnomaly={onReviewAnomaly}
            onAnalyzePayload={onAnalyzePayload}
          />
        </div>
        <div className="lg:col-span-1">
          <OrbitCopilotCard
            messages={chatMessages}
            onSendMessage={onSendMessage}
            isLoading={isCopilotLoading}
          />
        </div>
      </section>
    </div>
  );
};
