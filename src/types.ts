export type NavigationTab =
  | 'overview'
  | 'traffic'
  | 'threats'
  | 'alerts'
  | 'rules'
  | 'replay'
  | 'reports';

export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export interface AnomalyEvent {
  id: string;
  severity: SeverityLevel;
  event: string;
  ip: string;
  asset: string;
  timestamp: string;
  status: 'UNREVIEWED' | 'CONFIRMED' | 'MITIGATED' | 'DISMISSED';
  confidence: number;
  payloadSnippet: string;
  geoOrigin: string;
  cveId?: string;
  attackVector?: string;
  observedAtIso?: string;
  sourceType?: 'suricata_eve' | 'simulated' | 'manual';
}

export type DataMode = 'live' | 'demo';

export interface LiveTelemetry {
  windowMinutes: number;
  bucketMinutes: number;
  series: Array<{ start: string; bytes: number; flows: number; alerts: number }>;
  totals: { bytes: number; flows: number; unreviewedAlerts: number; reviewedAlerts: number };
  truncated: boolean;
}

export interface TrafficPoint {
  time: string;
  throughputGbps: number;
  activeFlows: number;
  threatRequests: number;
  synPackets: number;
}

export interface SecurityRule {
  id: string;
  name: string;
  pattern: string;
  action: 'BLOCK' | 'RATE_LIMIT' | 'CHALLENGE' | 'LOG';
  status: 'ACTIVE' | 'PAUSED';
  matchesCount: number;
  priority: number;
  category: string;
  lastTriggered: string;
}

export interface ThreatVector {
  origin: string;
  target: string;
  originCode: string;
  targetCode: string;
  riskScore: number;
  riskLabel: string;
  attackType: string;
  isIsolated: boolean;
}

export interface Operator {
  id: string;
  name: string;
  role: string;
  initials: string;
  avatarColor: string;
  shift: string;
}

export interface ChatMessage {
  id: string;
  sender: 'bot' | 'user';
  text: string;
  timestamp: string;
  confidence?: number;
}

export interface PersistenceStatus {
  persisted: boolean;
  target: 'supabase';
  error?: string;
  errorCode?: string;
  hint?: string;
  recordsWritten?: number;
}

export type GraphNodeType = 'ip' | 'asset' | 'event' | 'alert' | 'incident';

export interface AttackGraphNodeData {
  id: string;
  nodeType: GraphNodeType;
  label: string;
  subtitle?: string;
  severity?: SeverityLevel;
  mitreTechniqueId?: string;
  mitreTactic?: string;
  stageKind?: 'observed' | 'inferred';
  timestamp?: string;
  metadata?: Record<string, unknown>;
}

export interface AttackRelationshipEdge {
  id: string;
  incidentId: string;
  sourceNodeId: string;
  sourceNodeType: GraphNodeType;
  sourceLabel: string;
  targetNodeId: string;
  targetNodeType: GraphNodeType;
  targetLabel: string;
  relationshipType: string;
  stageKind: 'observed' | 'inferred';
  mitreTechniqueId?: string;
  mitreTechniqueName?: string;
  evidenceSummary: string;
  evidenceRefs: string[];
  correlationWeight: number;
  edgeSource: string;
  observedAt: string;
}

export interface MitreTechniqueHit {
  techniqueId: string;
  techniqueName: string;
  tactic: string;
  stageKind: 'observed' | 'inferred';
  evidenceEventIds: string[];
  basis?: 'rule_metadata' | 'phrase';
  evidence?: string;
}

export interface AttackTimelineEntry {
  id: string;
  timestamp: string;
  eventId: string;
  title: string;
  category: string;
  srcIp: string;
  asset: string;
  severity: SeverityLevel;
  stageKind: 'observed' | 'inferred';
  mitreTechniqueId?: string;
  mitreTactic?: string;
  evidenceSummary: string;
  sourceType: string;
}

export interface AttackIncident {
  id: string;
  title: string;
  summary: string;
  status: 'OPEN' | 'INVESTIGATING' | 'CONTAINED' | 'RESOLVED';
  severity: SeverityLevel;
  correlationScore: number;
  mlConfidence: number | null;
  affectedAssets: string[];
  sourceIps: string[];
  mitreTactics: string[];
  mitreTechniques: MitreTechniqueHit[];
  observedStages: string[];
  inferredStages: string[];
  eventCount: number;
  originType: 'suricata_eve' | 'simulated' | 'mixed' | 'correlated';
  firstSeen: string;
  lastSeen: string;
  nodes: AttackGraphNodeData[];
  edges: AttackRelationshipEdge[];
  timeline: AttackTimelineEntry[];
}

export interface SuricataStatsSnapshot {
  timestamp: string;
  uptimeSec: number | null;
  kernelPackets: number | null;
  kernelDrops: number | null;
  captureErrors: number | null;
  alertsTotal: number | null;
  rulesLoaded: number | null;
  activeFlows: number | null;
  totalFlows: number | null;
}

export interface SuricataWatcherStatus {
  sensorName: string;
  configured: boolean;
  evePath: string | null;
  wslDistro: string | null;
  reachable: boolean;
  status: 'healthy' | 'degraded' | 'offline' | 'unconfigured' | 'error';
  initialPositionMode: 'end' | 'beginning';
  backfillBytes: number;
  initializedOffset: boolean;
  lastHeartbeat: string | null;
  lastSensorActivityAt: string | null;
  lastIngestAt: string | null;
  bytesOffset: number;
  eventsIngested: number;
  statsEventsCount: number;
  ignoredEventsCount: number;
  processingFailures: number;
  eventLagMs: number | null;
  lastError: string | null;
  latestStats: SuricataStatsSnapshot | null;
  lastCorrelatedAt: string | null;
  incidentsCorrelated: number;
  incidentsPersisted: number;
  skippedUnchangedIncidents: number;
  lastCorrelationError: string | null;
  dbPersistence: PersistenceStatus | null;
}

export type IndicatorType = 'ip' | 'domain';
export type ThreatProviderId = 'abuseipdb' | 'virustotal' | 'otx';
/** "not_flagged" and "no_data" never mean "safe". */
export type ThreatVerdict = 'malicious' | 'suspicious' | 'not_flagged' | 'no_data';

export interface ThreatFact {
  label: string;
  value: string;
}

export interface ThreatProviderResult {
  provider: ThreatProviderId;
  name: string;
  status: 'ok' | 'not_configured' | 'not_supported' | 'rate_limited' | 'auth_error' | 'unavailable';
  /** Present only when the source answered. */
  verdict?: ThreatVerdict;
  summary: string;
  facts: ThreatFact[];
  checkedAt?: string;
  cached: boolean;
  /** The answer is older than a day and could not be renewed. */
  stale?: boolean;
  error?: string;
  retryAt?: string;
  link: string;
}

export interface ThreatReport {
  indicator: string;
  type: IndicatorType;
  verdict: ThreatVerdict | 'unknown';
  reason: string;
  providers: ThreatProviderResult[];
}

export interface ThreatProviderStatus {
  provider: ThreatProviderId;
  name: string;
  configured: boolean;
  hasKey: boolean;
  keyName: string;
  supports: IndicatorType[];
  retryAt?: string;
}

export interface ThreatCacheStatus {
  persisted: boolean;
  error?: string;
  hint?: string;
}

export interface ObservedIndicator {
  indicator: string;
  type: IndicatorType;
  alertCount: number;
  eventCount: number;
  lastSeen: string;
  maxSeverity?: SeverityLevel;
  report: ThreatReport | null;
}
