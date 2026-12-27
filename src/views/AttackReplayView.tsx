import React, { useState, useEffect, useCallback } from 'react';
import {
  RotateCcw,
  Zap,
  Server,
  Globe,
  GitBranch,
  AlertCircle,
  Database,
  RefreshCw,
  Upload,
  Shield,
  Clock,
  Activity,
} from 'lucide-react';
import { DemoNotice } from '../components/DataNotice';
import { ReputationCheck } from '../components/ReputationCheck';
import { apiPost } from '../lib/api';
import { AttackChainGraph } from '../components/AttackChainGraph';
import type {
  AnomalyEvent,
  AttackGraphNodeData,
  AttackIncident,
  AttackRelationshipEdge,
  PersistenceStatus,
  SuricataWatcherStatus,
} from '../types';

interface AttackReplayViewProps {
  anomalies?: AnomalyEvent[];
  isDemo: boolean;
  onAnomaliesUpdated?: () => void;
}

const SAMPLE_WSL_EVE_JSONL = [
  JSON.stringify({
    timestamp: new Date(Date.now() - 4 * 60000).toISOString(),
    event_type: 'alert',
    flow_id: 9012441,
    src_ip: '185.220.101.42',
    src_port: 51822,
    dest_ip: '10.0.1.20',
    dest_port: 443,
    proto: 'TCP',
    app_proto: 'http',
    alert: {
      action: 'allowed',
      signature_id: 2010935,
      signature: 'ET SCAN Potential SSH/HTTP Port Scan Inbound',
      category: 'Attempted Information Leak',
      severity: 2,
    },
    http: {
      hostname: 'edge-api-02.internal',
      url: '/.env',
      http_method: 'GET',
      http_user_agent: 'zgrab/0.x',
    },
  }),
  JSON.stringify({
    timestamp: new Date(Date.now() - 2 * 60000).toISOString(),
    event_type: 'alert',
    flow_id: 9012499,
    src_ip: '185.220.101.42',
    src_port: 51904,
    dest_ip: '10.0.1.20',
    dest_port: 443,
    proto: 'TCP',
    app_proto: 'http',
    alert: {
      action: 'allowed',
      signature_id: 2029811,
      signature: 'ET WEB_SERVER SQL Injection UNION SELECT Probe',
      category: 'Web Application Attack',
      severity: 1,
    },
    http: {
      hostname: 'edge-api-02.internal',
      url: "/api/v2/products?query=1' UNION SELECT credit_card FROM payments--",
      http_method: 'GET',
      http_user_agent: 'Mirai/3.0 Botnet',
    },
  }),
].join('\n');

export const AttackReplayView: React.FC<AttackReplayViewProps> = ({
  anomalies = [],
  isDemo,
  onAnomaliesUpdated,
}) => {
  const [viewMode, setViewMode] = useState<'chains' | 'replay'>('chains');

  // --- Preserved Scrubber Replay State ---
  const [timelineSec, setTimelineSec] = useState(30);

  // --- Phase 1: Attack Chain Intelligence & Suricata EVE State ---
  const [incidents, setIncidents] = useState<AttackIncident[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<AttackRelationshipEdge | null>(null);
  const [selectedNode, setSelectedNode] = useState<AttackGraphNodeData | null>(null);
  const [isLoadingChains, setIsLoadingChains] = useState(false);
  const [isCorrelating, setIsCorrelating] = useState(false);
  const [persistenceStatus, setPersistenceStatus] = useState<PersistenceStatus | null>(null);

  // Suricata EVE Ingestion state
  const [suricataStatus, setSuricataStatus] = useState<SuricataWatcherStatus | null>(null);
  const [showEveIngest, setShowEveIngest] = useState(false);
  const [eveInput, setEveInput] = useState('');
  const [eveOrigin, setEveOrigin] = useState<'suricata_eve' | 'simulated'>('simulated');
  const [isIngestingEve, setIsIngestingEve] = useState(false);
  const [eveResultMsg, setEveResultMsg] = useState<string | null>(null);

  const [statusError, setStatusError] = useState<string | null>(null);

  const selectedIncident =
    incidents.find((inc) => inc.id === selectedIncidentId) || incidents[0] || null;

  const loadSuricataStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/suricata/status');
      if (res.ok) {
        const data = (await res.json()) as SuricataWatcherStatus;
        setSuricataStatus(data);
      }
    } catch {
      // handled cleanly by null state
    }
  }, []);

  const loadPersistedChains = useCallback(async () => {
    setIsLoadingChains(true);
    try {
      const res = await fetch('/api/attack-chains');
      const data = await res.json();
      setPersistenceStatus(data.persistence || null);
      if (Array.isArray(data.incidents)) {
        setIncidents(data.incidents);
        if (data.incidents.length > 0) {
          setSelectedIncidentId((prev) => prev || data.incidents[0].id);
        }
      }
    } catch (err: unknown) {
      setPersistenceStatus({
        persisted: false,
        target: 'supabase',
        error: err instanceof Error ? err.message : 'Failed to fetch attack chains.',
      });
    } finally {
      setIsLoadingChains(false);
    }
  }, []);

  useEffect(() => {
    loadSuricataStatus();
    loadPersistedChains();
  }, [loadSuricataStatus, loadPersistedChains]);

  const handleCorrelateEvents = async (useLocalFallbackIfDbEmpty = true) => {
    setIsCorrelating(true);
    setSelectedEdge(null);
    setSelectedNode(null);
    try {
      const payload =
        useLocalFallbackIfDbEmpty && anomalies.length > 0
          ? {
              events: anomalies.map((a) => ({
                ...a,
                observedAtIso: a.observedAtIso ?? new Date().toISOString(),
                sourceType: isDemo ? 'simulated' : a.sourceType,
              })),
              persist: !isDemo, // demo alerts must never become stored incidents
            }
          : { persist: true };

      const res = await apiPost('/api/attack-chains/correlate', payload);
      const data = await res.json();
      setPersistenceStatus(payload.persist ? data.persistence || null : null);
      if (Array.isArray(data.incidents)) {
        setIncidents(data.incidents);
        if (data.incidents.length > 0) {
          setSelectedIncidentId(data.incidents[0].id);
        }
      }
      if (payload.persist && data.persistence?.persisted) await loadPersistedChains();
    } catch (err: unknown) {
      setPersistenceStatus({
        persisted: false,
        target: 'supabase',
        error: err instanceof Error ? err.message : 'Correlation request failed.',
      });
    } finally {
      setIsCorrelating(false);
    }
  };

  const handleSetStatus = async (id: string, status: AttackIncident['status']) => {
    setStatusError(null);
    try {
      const res = await apiPost(`/api/incidents/${encodeURIComponent(id)}/status`, { status });
      if (res.ok) {
        setIncidents((prev) => prev.map((inc) => (inc.id === id ? { ...inc, status } : inc)));
        return;
      }
      const data = await res.json();
      setStatusError(data.error || data.persistence?.error || 'The status was not saved.');
    } catch {
      setStatusError('The status was not saved: server not reachable.');
    }
  };

  const handlePollSuricataFile = async () => {
    setIsIngestingEve(true);
    setEveResultMsg(null);
    try {
      const res = await apiPost('/api/suricata/poll');
      const data = await res.json();
      if (!res.ok) {
        setEveResultMsg(data.error || 'Poll failed.');
        return;
      }
      if (data.status) setSuricataStatus(data.status);
      if (data.ingestResult) {
        setEveResultMsg(
          `Polled EVE file: ${data.ingestResult.parsedCount} event(s), ${data.ingestResult.statsCount || 0} stats, ${data.ingestResult.ignoredCount || 0} ignored, ${data.ingestResult.alertsGenerated} alert(s), ${data.ingestResult.failedLines} error(s).`
        );
        if (data.correlationPersistence) {
          setPersistenceStatus(data.correlationPersistence);
        }
        if (Array.isArray(data.correlatedIncidents) && data.correlatedIncidents.length > 0) {
          setIncidents(data.correlatedIncidents);
          setSelectedIncidentId(data.correlatedIncidents[0].id);
          await loadPersistedChains();
        }
        onAnomaliesUpdated?.();
      } else {
        setEveResultMsg(data.status?.lastError || 'No new lines in configured Suricata EVE file.');
      }
    } catch (err: unknown) {
      setEveResultMsg(err instanceof Error ? err.message : 'Poll failed.');
    } finally {
      setIsIngestingEve(false);
    }
  };

  const handleIngestEveJson = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!eveInput.trim()) return;
    setIsIngestingEve(true);
    setEveResultMsg(null);

    try {
      const res = await apiPost('/api/suricata/eve', {
        eveJsonLines: eveInput,
        originType: eveOrigin,
        correlate: true,
      });
      const data = await res.json();
      if (!res.ok) {
        setEveResultMsg(data.error || 'EVE ingestion failed.');
        return;
      }
      const firstFail =
        data.persistence?.suricataEvents?.persisted === false
          ? data.persistence.suricataEvents
          : data.persistence?.anomalies?.persisted === false
          ? data.persistence.anomalies
          : data.incidentPersistence;

      if (firstFail) {
        setPersistenceStatus(firstFail);
      }

      setEveResultMsg(
        `Parsed ${data.parsedCount || 0} EVE record(s), ${data.statsCount || 0} stats, ${data.ignoredCount || 0} ignored, generated ${data.alertsGenerated || 0} alert(s), ${data.failedLines || 0} error(s). DB persisted: ${data.dbAllPersisted ? 'YES' : 'NO'}.`
      );

      if (Array.isArray(data.incidents) && data.incidents.length > 0) {
        setIncidents(data.incidents);
        setSelectedIncidentId(data.incidents[0].id);
        if (data.dbAllPersisted) await loadPersistedChains();
      }
      onAnomaliesUpdated?.();
      await loadSuricataStatus();
    } catch (err: unknown) {
      setEveResultMsg(err instanceof Error ? err.message : 'EVE ingestion failed.');
    } finally {
      setIsIngestingEve(false);
    }
  };

  // --- Preserved Scrubber Replay Logic ---
  const getPhaseInfo = (sec: number) => {
    if (sec < 15) {
      return {
        phase: 'Phase 1: Initial Reconnaissance & SYN Probing',
        status: 'NORMAL / ELEVATING',
        gbps: '0.85 Gbps',
        desc: 'Botnet nodes in Frankfurt and Moscow initiate SYN packet bursts on port 443.',
        activeNodes: ['Botnet Pool A'],
        mitigation: 'SYN Cookie Challenge initiated by Edge Gateway.',
      };
    } else if (sec < 35) {
      return {
        phase: 'Phase 2: Layer 7 Volumetric HTTP Flood Surge',
        status: 'CRITICAL ATTACK SURGE',
        gbps: '4.20 Gbps',
        desc: '18,000 requests/sec flooding /api/v2/products. Target CPU load at 88%.',
        activeNodes: ['Botnet Pool A', 'Botnet Pool B'],
        mitigation: 'Auto-rate-limiting triggered. WAF SQLi filter active.',
      };
    } else if (sec < 50) {
      return {
        phase: 'Phase 3: BGP Flowspec & Edge Quarantine',
        status: 'CONTAINMENT IN PROGRESS',
        gbps: '2.10 Gbps',
        desc: 'Malicious AS202425 IP range rerouted to blackhole scrubbers.',
        activeNodes: ['Edge Scrubber Node'],
        mitigation: '92.4% traffic dropped before reaching internal cluster.',
      };
    } else {
      return {
        phase: 'Phase 4: Post-Mitigation Baseline Restoration',
        status: 'STABILIZED',
        gbps: '1.20 Gbps',
        desc: 'Normal user connections restored. System throughput within SLA boundaries.',
        activeNodes: ['Legitimate Edge Proxy'],
        mitigation: 'All threat vectors quarantined.',
      };
    }
  };

  const currentPhase = getPhaseInfo(timelineSec);

  return (
    <div className="flex flex-col gap-5">
      {viewMode === 'replay' && (
        <DemoNotice>This replay is a scripted example, not a recorded attack.</DemoNotice>
      )}
      {/* Top Banner + Mode Switcher */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="font-display text-lg font-extrabold text-[#253835] mb-1 flex items-center gap-2 m-0">
            {viewMode === 'chains' ? (
              <GitBranch className="w-5 h-5 text-[#d49b28]" />
            ) : (
              <RotateCcw className="w-5 h-5 text-[#d49b28]" />
            )}
            <span>
              {viewMode === 'chains'
                ? 'Attack Chain Intelligence & Causal Graph'
                : 'Incident Forensics & Attack Sequence Replay'}
            </span>
          </h2>
          <p className="text-xs text-[#6c8582] m-0 mt-1">
            {viewMode === 'chains'
              ? 'Correlate Suricata EVE JSON and security alerts into MITRE-mapped incident chains with interactive edge evidence.'
              : 'Scrub through historical DDoS attack telemetry to analyze vector propagation and mitigation response times.'}
          </p>
        </div>

        <div className="bg-[#dce3e0] p-1 rounded-full flex gap-1 text-xs font-bold">
          <button
            type="button"
            onClick={() => setViewMode('chains')}
            className={`px-4 py-2 rounded-full border-none cursor-pointer transition-all flex items-center gap-1.5 ${
              viewMode === 'chains'
                ? 'bg-[#334d4a] text-white shadow-xs'
                : 'bg-transparent text-[#253835]'
            }`}
          >
            <GitBranch className="w-3.5 h-3.5" />
            <span>Attack Chain Graph</span>
          </button>
          <button
            type="button"
            onClick={() => setViewMode('replay')}
            className={`px-4 py-2 rounded-full border-none cursor-pointer transition-all flex items-center gap-1.5 ${
              viewMode === 'replay'
                ? 'bg-[#334d4a] text-white shadow-xs'
                : 'bg-transparent text-[#253835]'
            }`}
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>DDoS Scrubber Replay</span>
          </button>
        </div>
      </div>

      {viewMode === 'chains' ? (
        <>
          {/* Explicit Supabase Persistence Error / Status Banner */}
          {persistenceStatus && !persistenceStatus.persisted && (
            <div className="bg-[#fde8e8] border border-[#d94b4b]/40 text-[#7a1f1f] rounded-2xl p-4 text-xs flex items-start gap-3">
              <AlertCircle className="w-5 h-5 text-[#d94b4b] shrink-0 mt-0.5" />
              <div className="flex-1">
                <div className="font-bold uppercase tracking-wider text-[11px] mb-0.5">
                  Supabase Persistence Error ({persistenceStatus.errorCode || 'DB_ERROR'})
                </div>
                <div className="font-medium">{persistenceStatus.error}</div>
                {persistenceStatus.hint && (
                  <div className="mt-1 text-[11px] opacity-85 font-mono-code">
                    Action required: {persistenceStatus.hint}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Suricata WSL2 EVE Pipeline Bar */}
          <div className="bg-white rounded-[32px] p-5 border border-[#d4deda] shadow-sm flex flex-col gap-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="w-9 h-9 rounded-2xl bg-[#334d4a] text-[#d49b28] grid place-items-center">
                  <Activity className="w-4 h-4" />
                </div>
                <div>
                  <div className="text-xs font-extrabold text-[#253835] flex items-center gap-2">
                    <span>Suricata EVE JSON Pipeline (WSL2 / HTTP)</span>
                    <span
                      className={`text-[10px] font-bold px-2.5 py-0.5 rounded-full uppercase ${
                        suricataStatus?.status === 'healthy'
                          ? 'bg-[#e8f5e9] text-[#2d9d78]'
                          : suricataStatus?.status === 'degraded'
                          ? 'bg-[#fdf3e1] text-[#b8821a]'
                          : suricataStatus?.status === 'error'
                          ? 'bg-[#fde8e8] text-[#d94b4b]'
                          : 'bg-[#dce3e0] text-[#334d4a]'
                      }`}
                    >
                      {suricataStatus?.status || 'checking'}
                    </span>
                  </div>
                  <div className="text-[11px] text-[#6c8582] font-mono-code mt-0.5">
                    {suricataStatus?.evePath
                      ? `Path: ${suricataStatus.evePath} · Mode: ${suricataStatus.initialPositionMode} · Offset: ${suricataStatus.bytesOffset.toLocaleString()}B · Events: ${suricataStatus.eventsIngested} · Stats: ${suricataStatus.statsEventsCount} · Ignored: ${suricataStatus.ignoredEventsCount} · Errors: ${suricataStatus.processingFailures}`
                      : suricataStatus?.lastError ||
                        'Configure SURICATA_EVE_PATH or SURICATA_WSL_DISTRO in .env.local, or ship EVE JSONL to POST /api/suricata/eve.'}
                    {suricataStatus?.latestStats && (
                      <span className="block text-[10px] text-[#334d4a] mt-0.5">
                        Engine Stats — Rules: {suricataStatus.latestStats.rulesLoaded ?? 'N/A'} ·
                        Kernel Pkts: {suricataStatus.latestStats.kernelPackets ?? 'N/A'} ·
                        Drops: {suricataStatus.latestStats.kernelDrops ?? 0} ·
                        Active Flows: {suricataStatus.latestStats.activeFlows ?? 'N/A'}
                      </span>
                    )}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={handlePollSuricataFile}
                  disabled={isIngestingEve}
                  className="bg-[#f0f5f3] hover:bg-[#dce3e0] text-[#253835] px-4 py-2 rounded-full text-xs font-bold border border-[#d4deda] cursor-pointer flex items-center gap-1.5"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${isIngestingEve ? 'animate-spin' : ''}`} />
                  <span>Poll EVE File</span>
                </button>
                <button
                  type="button"
                  onClick={() => setShowEveIngest((v) => !v)}
                  className="bg-[#334d4a] hover:bg-[#253835] text-white px-4 py-2 rounded-full text-xs font-bold border-none cursor-pointer flex items-center gap-1.5"
                >
                  <Upload className="w-3.5 h-3.5 text-[#d49b28]" />
                  <span>Ingest EVE JSONL</span>
                </button>
                <button
                  type="button"
                  onClick={() => handleCorrelateEvents(false)}
                  disabled={isCorrelating}
                  className="bg-[#d49b28] hover:bg-[#b8821a] text-white px-4 py-2 rounded-full text-xs font-bold border-none cursor-pointer flex items-center gap-1.5"
                >
                  <GitBranch className="w-3.5 h-3.5" />
                  <span>{isCorrelating ? 'Correlating...' : 'Correlate Supabase Events'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => handleCorrelateEvents(true)}
                  disabled={isCorrelating}
                  className="bg-white hover:bg-[#f0f5f3] text-[#334d4a] px-4 py-2 rounded-full text-xs font-bold border border-[#d4deda] cursor-pointer"
                >
                  Correlate Active Alerts ({anomalies.length})
                </button>
              </div>
            </div>

            {showEveIngest && (
              <form
                onSubmit={handleIngestEveJson}
                className="bg-[#f0f5f3] p-4 rounded-2xl border border-[#d4deda] flex flex-col gap-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-bold text-[#253835]">
                    Paste Suricata <code className="font-mono-code">eve.json</code> lines (JSONL)
                  </span>
                  <div className="flex items-center gap-2">
                    <select
                      value={eveOrigin}
                      onChange={(e) =>
                        setEveOrigin(e.target.value as 'suricata_eve' | 'simulated')
                      }
                      className="bg-white border border-[#d4deda] rounded-full px-3 py-1 text-[11px] font-bold text-[#253835]"
                    >
                      <option value="suricata_eve">Origin: Real Suricata EVE</option>
                      <option value="simulated">Origin: Simulated Test EVE</option>
                    </select>
                    <button
                      type="button"
                      onClick={() => {
                        setEveInput(SAMPLE_WSL_EVE_JSONL);
                        setEveOrigin('simulated');
                      }}
                      className="bg-white hover:bg-[#dce3e0] text-[#334d4a] border border-[#d4deda] rounded-full px-3 py-1 text-[11px] font-bold cursor-pointer"
                    >
                      Load Sample Test EVE
                    </button>
                  </div>
                </div>

                <textarea
                  rows={4}
                  value={eveInput}
                  onChange={(e) => setEveInput(e.target.value)}
                  placeholder='{"timestamp":"2026-12-19T11:30:00Z","event_type":"alert","src_ip":"185.220.101.42","dest_ip":"10.0.1.20","dest_port":443,"proto":"TCP","alert":{"signature":"ET SCAN...","signature_id":2010935,"category":"Attempted Information Leak","severity":2}}'
                  className="w-full rounded-xl border border-[#d4deda] bg-white p-3 text-xs font-mono-code text-[#253835] outline-none"
                />

                <div className="flex items-center justify-between gap-3">
                  <span className="text-[11px] text-[#6c8582]">
                    {eveResultMsg || 'Deduplicated by SHA-256 event key and persisted to Supabase.'}
                  </span>
                  <button
                    type="submit"
                    disabled={isIngestingEve || !eveInput.trim()}
                    className="bg-[#d49b28] hover:bg-[#b8821a] text-white px-5 py-2 rounded-full text-xs font-bold border-none cursor-pointer disabled:opacity-50"
                  >
                    {isIngestingEve ? 'Ingesting...' : 'Ingest & Correlate'}
                  </button>
                </div>
              </form>
            )}
          </div>

          {/* Incidents Selector + Graph Workspace */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* Incident List */}
            <div className="lg:col-span-4 bg-white rounded-[32px] p-5 border border-[#d4deda] shadow-sm flex flex-col gap-3">
              <div className="flex items-center justify-between">
                <h3 className="font-display text-base font-extrabold text-[#253835] m-0">
                  Correlated Incidents ({incidents.length})
                </h3>
                <button
                  type="button"
                  onClick={loadPersistedChains}
                  className="text-xs font-bold text-[#334d4a] bg-[#f0f5f3] hover:bg-[#dce3e0] px-3 py-1 rounded-full border border-[#d4deda] cursor-pointer flex items-center gap-1"
                >
                  <Database className="w-3 h-3" />
                  <span>{isLoadingChains ? 'Loading...' : 'Reload DB'}</span>
                </button>
              </div>

              {incidents.length === 0 ? (
                <div className="bg-[#f0f5f3] rounded-2xl p-5 text-center text-xs text-[#6c8582]">
                  No correlated attack chains loaded yet. Ingest Suricata EVE JSON or click{' '}
                  <b>Correlate Active Alerts</b> to build chains.
                </div>
              ) : (
                <div className="flex flex-col gap-2.5 max-h-[540px] overflow-y-auto pr-1">
                  {incidents.map((inc) => {
                    const active = selectedIncident?.id === inc.id;
                    return (
                      <button
                        key={inc.id}
                        type="button"
                        onClick={() => {
                          setSelectedIncidentId(inc.id);
                          setSelectedEdge(null);
                          setSelectedNode(null);
                        }}
                        className={`text-left p-4 rounded-2xl border transition-all cursor-pointer ${
                          active
                            ? 'bg-[#334d4a] text-white border-[#d49b28] shadow-md'
                            : 'bg-[#f7faf9] text-[#253835] border-[#d4deda] hover:bg-[#f0f5f3]'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 mb-1.5">
                          <span
                            className={`text-[10px] font-extrabold px-2 py-0.5 rounded-full uppercase ${
                              inc.severity === 'CRITICAL'
                                ? 'bg-[#fde8e8] text-[#d94b4b]'
                                : inc.severity === 'HIGH'
                                ? 'bg-[#fdf3e1] text-[#b8821a]'
                                : 'bg-[#e3f2fd] text-[#1976d2]'
                            }`}
                          >
                            {inc.severity}
                          </span>
                          <span className="text-[10px] font-bold opacity-80">{inc.status}</span>
                          <span className="text-[10px] font-mono-code opacity-80">
                            Corr: {inc.correlationScore}/100 · ML:{' '}
                            {inc.mlConfidence !== null ? `${inc.mlConfidence}%` : 'N/A'}
                          </span>
                        </div>
                        <div className="text-xs font-bold leading-snug mb-1">{inc.title}</div>
                        <div className="text-[11px] opacity-75">
                          {inc.eventCount} event(s) · Assets: {inc.affectedAssets.join(', ')}
                        </div>
                        <div className="flex flex-wrap gap-1 mt-2">
                          {inc.mitreTechniques.map((m) => (
                            <span
                              key={m.techniqueId}
                              title={`${m.techniqueName}. ${m.evidence ?? ''}`}
                              className={`text-[9px] font-mono-code font-bold px-1.5 py-0.5 rounded ${
                                active
                                  ? 'bg-white/15 text-[#d49b28]'
                                  : 'bg-[#dce3e0] text-[#334d4a]'
                              }`}
                            >
                              {m.techniqueId}
                            </span>
                          ))}
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Graph + Evidence Inspector */}
            <div className="lg:col-span-8 flex flex-col gap-5">
              {selectedIncident ? (
                <>
                  <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm">
                    <div className="flex flex-wrap items-start justify-between gap-3 mb-4">
                      <div>
                        <div className="text-[10px] font-bold uppercase tracking-widest text-[#d49b28]">
                          {selectedIncident.id} · Origin: {selectedIncident.originType}
                        </div>
                        <h3 className="font-display text-lg font-extrabold text-[#253835] m-0 mt-0.5">
                          {selectedIncident.title}
                        </h3>
                        <p className="text-xs text-[#6c8582] mt-1 mb-0">
                          {selectedIncident.summary}
                        </p>
                      </div>

                      <div className="flex gap-2 text-xs">
                        <label className="bg-[#f0f5f3] px-3 py-2 rounded-xl border border-[#d4deda] text-center">
                          <span className="text-[9px] font-bold text-[#6c8582] uppercase block">
                            Status
                          </span>
                          <select
                            value={selectedIncident.status}
                            disabled={isDemo}
                            onChange={(e) =>
                              handleSetStatus(
                                selectedIncident.id,
                                e.target.value as AttackIncident['status']
                              )
                            }
                            className="bg-transparent border-none font-bold text-[#334d4a]"
                          >
                            {['OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED'].map((s) => (
                              <option key={s}>{s}</option>
                            ))}
                          </select>
                        </label>
                        <div className="bg-[#f0f5f3] px-3 py-2 rounded-xl border border-[#d4deda] text-center">
                          <span className="text-[9px] font-bold text-[#6c8582] uppercase block">
                            Correlation
                          </span>
                          <b className="font-mono-code text-[#334d4a]">
                            {selectedIncident.correlationScore}/100
                          </b>
                        </div>
                        <div className="bg-[#f0f5f3] px-3 py-2 rounded-xl border border-[#d4deda] text-center">
                          <span className="text-[9px] font-bold text-[#6c8582] uppercase block">
                            ML Confidence
                          </span>
                          <b className="font-mono-code text-[#2d9d78]">
                            {selectedIncident.mlConfidence !== null
                              ? `${selectedIncident.mlConfidence}%`
                              : 'Not scored'}
                          </b>
                        </div>
                      </div>
                    </div>

                    {statusError && (
                      <p role="alert" className="text-xs font-bold text-[#d94b4b] mt-0">
                        {statusError}
                      </p>
                    )}

                    <div className="text-[11px] text-[#253835] mb-3">
                      <b>MITRE ATT&CK:</b>{' '}
                      {selectedIncident.mitreTechniques.length === 0
                        ? 'No technique is supported by the evidence so far.'
                        : null}
                      <ul className="m-0 mt-1 pl-4">
                        {selectedIncident.mitreTechniques.map((m) => (
                          <li key={m.techniqueId}>
                            <b className="font-mono-code">{m.techniqueId}</b> {m.techniqueName} (
                            {m.tactic}), {m.evidenceEventIds.length} alert(s).{' '}
                            <span className="text-[#6c8582]">
                              {m.basis === 'rule_metadata' ? 'Strong' : 'Moderate'} basis
                              {m.evidence ? `: ${m.evidence}` : ''}
                            </span>
                          </li>
                        ))}
                      </ul>
                    </div>

                    {!isDemo && selectedIncident.originType !== 'simulated' && (
                      <div className="text-[11px] text-[#253835] mb-3">
                        <b>Source reputation:</b>
                        <ul className="m-0 mt-1 pl-4">
                          {selectedIncident.sourceIps.slice(0, 10).map((ip) => (
                            <li key={ip}>
                              <span className="font-mono-code font-bold">{ip}</span>
                              <ReputationCheck indicator={ip} />
                            </li>
                          ))}
                        </ul>
                        {selectedIncident.sourceIps.length > 10 &&
                          `Showing 10 of ${selectedIncident.sourceIps.length} sources.`}
                      </div>
                    )}

                    {/* Observed vs Inferred Legend */}
                    <div className="flex flex-wrap items-center gap-3 text-[11px] mb-3">
                      <span className="font-bold text-[#253835]">Observed Stages:</span>
                      {selectedIncident.observedStages.map((s) => (
                        <span
                          key={s}
                          className="bg-[#e8f5e9] text-[#2d9d78] font-bold px-2.5 py-0.5 rounded-full"
                        >
                          {s}
                        </span>
                      ))}
                      {selectedIncident.inferredStages.length > 0 && (
                        <>
                          <span className="font-bold text-[#d94b4b] ml-2">Inferred Links:</span>
                          {selectedIncident.inferredStages.map((s) => (
                            <span
                              key={s}
                              className="bg-[#fde8e8] text-[#d94b4b] font-bold px-2.5 py-0.5 rounded-full"
                            >
                              {s}
                            </span>
                          ))}
                        </>
                      )}
                    </div>

                    <AttackChainGraph
                      incident={selectedIncident}
                      selectedEdgeId={selectedEdge?.id || null}
                      selectedNodeId={selectedNode?.id || null}
                      onSelectEdge={setSelectedEdge}
                      onSelectNode={setSelectedNode}
                    />

                    {/* Edge / Node Evidence Inspector */}
                    <div className="mt-4 bg-[#334d4a] text-white rounded-2xl p-4 text-xs">
                      {selectedEdge ? (
                        <div>
                          <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
                            <span className="text-[10px] font-extrabold uppercase tracking-wider text-[#d49b28]">
                              Relationship Evidence · {selectedEdge.relationshipType} (
                              {selectedEdge.stageKind.toUpperCase()})
                            </span>
                            <span className="font-mono-code text-[11px] text-white/80">
                              Source: {selectedEdge.edgeSource} · Weight:{' '}
                              {selectedEdge.correlationWeight} ·{' '}
                              {new Date(selectedEdge.observedAt).toLocaleString()}
                            </span>
                          </div>
                          <div className="font-bold text-white mb-1">
                            {selectedEdge.sourceLabel} → {selectedEdge.targetLabel}
                          </div>
                          <div className="text-white/85">{selectedEdge.evidenceSummary}</div>
                          {selectedEdge.mitreTechniqueId && (
                            <div className="mt-1.5 text-[11px] font-mono-code text-[#d49b28]">
                              MITRE ATT&CK: {selectedEdge.mitreTechniqueId} —{' '}
                              {selectedEdge.mitreTechniqueName}
                            </div>
                          )}
                        </div>
                      ) : selectedNode ? (
                        <div>
                          <div className="text-[10px] font-extrabold uppercase tracking-wider text-[#d49b28] mb-1">
                            Node Details · {selectedNode.nodeType.toUpperCase()}
                          </div>
                          <div className="font-bold text-white">{selectedNode.label}</div>
                          {selectedNode.subtitle && (
                            <div className="text-white/80 font-mono-code mt-0.5">
                              {selectedNode.subtitle}
                            </div>
                          )}
                          {selectedNode.metadata && (
                            <pre className="mt-2 bg-black/25 p-2.5 rounded-xl font-mono-code text-[11px] text-[#d49b28] overflow-x-auto">
                              {JSON.stringify(selectedNode.metadata, null, 2)}
                            </pre>
                          )}
                        </div>
                      ) : (
                        <div className="text-white/75 flex items-center gap-2">
                          <Shield className="w-4 h-4 text-[#d49b28]" />
                          <span>
                            Click any node or edge in the attack graph to inspect supporting
                            timestamps, relationship weights, and raw evidence.
                          </span>
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Chronological Incident Timeline */}
                  <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm">
                    <h4 className="font-display text-base font-extrabold text-[#253835] flex items-center gap-2 mt-0 mb-4">
                      <Clock className="w-4 h-4 text-[#d49b28]" />
                      <span>Chronological Attack Timeline</span>
                    </h4>
                    <div className="flex flex-col gap-3">
                      {selectedIncident.timeline.map((item) => (
                        <div
                          key={item.id}
                          className="p-3.5 rounded-2xl bg-[#f7faf9] border border-[#d4deda] flex flex-wrap items-start justify-between gap-3 text-xs"
                        >
                          <div>
                            <div className="flex items-center gap-2 mb-1">
                              <span className="font-mono-code text-[11px] font-bold text-[#334d4a]">
                                {new Date(item.timestamp).toLocaleTimeString()}
                              </span>
                              <span className="font-bold text-[#253835]">{item.title}</span>
                              {item.mitreTechniqueId && (
                                <span className="bg-[#dce3e0] text-[#334d4a] text-[10px] font-mono-code font-bold px-2 py-0.5 rounded">
                                  {item.mitreTechniqueId}
                                </span>
                              )}
                              <span
                                className={`text-[10px] font-bold px-2 py-0.5 rounded-full uppercase ${
                                  item.stageKind === 'observed'
                                    ? 'bg-[#e8f5e9] text-[#2d9d78]'
                                    : 'bg-[#fde8e8] text-[#d94b4b]'
                                }`}
                              >
                                {item.stageKind}
                              </span>
                            </div>
                            <div className="text-[11px] text-[#6c8582] font-mono-code">
                              {item.srcIp} → {item.asset} · Origin: {item.sourceType}
                            </div>
                            <div className="text-[11px] text-[#253835] mt-1 font-mono-code">
                              {item.evidenceSummary}
                            </div>
                          </div>
                          <span className="text-[10px] font-extrabold px-2.5 py-1 rounded-full bg-[#334d4a] text-white">
                            {item.severity}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                </>
              ) : (
                <div className="bg-white rounded-[32px] p-10 border border-[#d4deda] shadow-sm text-center text-xs text-[#6c8582]">
                  Select or correlate an incident on the left to explore its interactive Attack
                  Chain Graph and timeline.
                </div>
              )}
            </div>
          </div>
        </>
      ) : (
        /* PRESERVED EXISTING DDOS SCRUBBER REPLAY EXPERIENCE */
        <div className="bg-[#334d4a] text-white rounded-[32px] p-6 border border-white/10 shadow-xl">
          <div className="flex justify-between items-center mb-4">
            <div>
              <span className="text-[10px] font-bold text-[#d49b28] uppercase tracking-wider block">
                TIMELINE TIME-SCRUBBER
              </span>
              <h3 className="font-display text-xl font-bold text-white m-0">
                {currentPhase.phase}
              </h3>
            </div>
            <span className="text-xs font-mono-code bg-white/10 px-3 py-1 rounded-full text-[#d49b28] font-bold">
              T + {timelineSec} SECONDS
            </span>
          </div>

          <div className="my-6">
            <input
              type="range"
              min={0}
              max={60}
              value={timelineSec}
              onChange={(e) => setTimelineSec(Number(e.target.value))}
              className="w-full accent-[#d49b28] h-2 bg-white/20 rounded-lg cursor-pointer"
            />
            <div className="flex justify-between text-[10px] font-mono-code text-white/60 mt-2">
              <span>T+0s (Recon)</span>
              <span>T+15s (Surge)</span>
              <span>T+30s (Peak DDoS)</span>
              <span>T+45s (BGP Reroute)</span>
              <span>T+60s (Restored)</span>
            </div>
          </div>

          <div className="bg-white/5 rounded-2xl p-6 border border-white/10 my-4 grid grid-cols-1 md:grid-cols-3 gap-6 text-center">
            <div className="p-4 bg-white/5 rounded-xl border border-white/10 flex flex-col items-center justify-center">
              <Globe className="w-8 h-8 text-[#d94b4b] mb-2 animate-pulse" />
              <b className="text-xs font-bold text-white block">Botnet Sources (Frankfurt)</b>
              <span className="text-[10px] text-white/60 font-mono-code">185.220.101.42</span>
            </div>

            <div className="p-4 bg-white/5 rounded-xl border border-white/10 flex flex-col items-center justify-center relative">
              <div className="text-xs font-bold text-[#d49b28] mb-1">
                Volume: {currentPhase.gbps}
              </div>
              <Zap className="w-8 h-8 text-[#d49b28] mb-2" />
              <b className="text-xs font-bold text-white block">Edge Proxy Scrubber</b>
              <span className="text-[10px] text-white/60 font-mono-code">edge-api-02</span>
            </div>

            <div className="p-4 bg-white/5 rounded-xl border border-white/10 flex flex-col items-center justify-center">
              <Server className="w-8 h-8 text-[#2d9d78] mb-2" />
              <b className="text-xs font-bold text-white block">Internal Microservices</b>
              <span className="text-[10px] text-white/60 font-mono-code">auth-service</span>
            </div>
          </div>

          <div className="bg-white/10 p-4 rounded-xl border border-white/10 text-xs flex justify-between items-center">
            <div>
              <b className="text-[#d49b28] block mb-0.5">Mitigation Protocol Executed:</b>
              <span className="text-white/90">{currentPhase.mitigation}</span>
            </div>
            <span className="font-extrabold text-[#d49b28] text-sm font-display">
              {currentPhase.status}
            </span>
          </div>
        </div>
      )}
    </div>
  );
};
