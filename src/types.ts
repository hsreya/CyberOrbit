export type NavigationTab =
  | 'overview'
  | 'traffic'
  | 'map'
  | 'threats'
  | 'alerts'
  | 'rules'
  | 'replay'
  | 'honeypot'
  | 'coverage'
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
  sourceType?: 'suricata_eve' | 'simulated' | 'manual' | 'honeypot';
  feedback?: AlertFeedbackInfo;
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

export interface IncidentActivity {
  id: string;
  incidentId: string;
  kind: 'status' | 'note' | 'evidence' | 'mitre' | 'merged' | 'response';
  /** Typed by the analyst. CyberOrbit has no user accounts, so it is not verified. */
  actor: string;
  note: string;
  details: {
    from?: string;
    to?: string;
    into?: string;
    outcome?: string;
    type?: 'observation' | 'hypothesis';
    mark?: 'supports' | 'not_relevant' | 'unmarked';
    /** 'accepted' and 'rejected' are for techniques, the others for response actions. */
    decision?: 'accepted' | 'rejected' | 'approved' | 'declined' | 'ended' | 'done' | 'failed';
    action?: ResponseAction;
    target?: string;
    title?: string;
    simulated?: boolean;
    minutes?: number;
    until?: string;
    techniqueId?: string;
    techniqueName?: string;
    tactic?: string;
    evidenceIds?: string[];
  };
  createdAt: string;
}

export interface RelatedRecord {
  id: string;
  eventType: string;
  timestamp: string;
  summary: string;
}

export interface EvidenceItem {
  id: string;
  title: string;
  observedAt: string;
  severity: SeverityLevel | null;
  sourceIp: string;
  sourcePort: number | null;
  target: string;
  targetPort: number | null;
  proto: string | null;
  origin: string;
  signatureId: number | null;
  summary: string;
  rawRecord: Record<string, unknown> | null;
  /** Other Suricata records of the same connection. */
  related: RelatedRecord[];
}

export interface Investigation {
  incidentId: string;
  status: AttackIncident['status'];
  evidence: EvidenceItem[];
  evidenceTotal: number;
  history: {
    available: boolean;
    error?: string;
    activity: IncidentActivity[];
    truncated: boolean;
  };
  techniques: Array<{ techniqueId: string; techniqueName: string; tactic: string }>;
}

export type ResponseAction = 'block_address' | 'isolate_computer' | 'manual_step';

/** Connections of one address in the stored records. */
export interface ResponseImpact {
  from: string;
  to: string;
  connections: number;
  peers: Array<{ address: string; connections: number }>;
  peerCount: number;
  /** The peers come from the newest connections only. */
  partial: boolean;
}

export interface ResponseSuggestion {
  key: string;
  action: ResponseAction;
  target: string;
  title: string;
  why: string;
  evidenceIds: string[];
  /**
   * Only for real blocks: 'failed' was never applied, 'lost' was approved but is not in the firewall now,
   * and 'unknown' means the firewall could not be read.
   */
  state: 'suggested' | 'active' | 'expired' | 'ended' | 'declined' | 'done' | 'failed' | 'lost' | 'unknown';
  /** False for manual steps, which a person does, and when the last decision was a real block. */
  simulated: boolean;
  /** An analyst may approve a real block of this address now. */
  canBlock: boolean;
  /** Packets the firewall dropped so far. Only while a real block is active. */
  droppedPackets: number | null;
  refused?: string;
  decision: { actor: string; at: string; note: string; until: string | null } | null;
  /** What it would have stopped in the past seven days. */
  impact: ResponseImpact | null;
  /** What it would have stopped since it was approved. */
  soFar: ResponseImpact | null;
  warnings: string[];
  commands: { where: string; run: string; undo: string } | null;
}

export interface FirewallBlock {
  address: string;
  secondsLeft: number;
  packets: number;
}

/** Read from the firewall in Ubuntu, not from CyberOrbit's own records. */
export interface FirewallStatus {
  ready: boolean;
  reason: string | null;
  blocks: FirewallBlock[];
}

/** What analysts said before about the same kind of alert from the same address. */
export interface AlertFeedbackInfo {
  falseAlarms: number;
  real: number;
  /** Moved down the list. Never hidden. */
  lowered: boolean;
}

export interface AlertScore {
  event: string;
  falseAlarms: number;
  real: number;
}

export interface AlertFeedbackOverview {
  /** False until migration 006 was run. */
  available: boolean;
  error: string | null;
  scores: AlertScore[];
  recent: Array<{ event: string; verdict: 'real' | 'false_alarm' | 'undone'; actor: string; note: string; at: string; alerts: number }>;
}

interface MapNumbers {
  connections: number;
  bytes: number;
  /** Not reviewed yet, or confirmed as real. */
  openAlerts: number;
  /** Marked as a false alarm, or mitigated. */
  closedAlerts: number;
}

export interface MapDevice extends MapNumbers {
  address: string;
  /** Known only for this computer and its WSL. */
  label: string | null;
}

export interface MapServer extends MapNumbers {
  address: string;
  names: string[];
  ports: number[];
  /** Connections that the outside server started, as far as Suricata saw. */
  incoming: number;
}

export interface MapGroup extends MapNumbers {
  id: string;
  label: string;
  servers: MapServer[];
}

export interface MapLink extends MapNumbers {
  /** The address of one of our devices. */
  from: string;
  /** The address of another device, or the id of a group. */
  to: string;
}

export interface MapAlert {
  id: string;
  event: string;
  severity: string;
  status: string;
  from: string;
  to: string;
  at: string;
}

export interface NetworkMap {
  hours: number;
  from: string;
  to: string;
  /** True when there were more records than were read. */
  truncated: boolean;
  devices: MapDevice[];
  groups: MapGroup[];
  links: MapLink[];
  alerts: MapAlert[];
  /** Messages to everyone nearby, by sender. */
  announcements: Array<{ address: string; label: string | null; connections: number }>;
}

/** A time in which the sensor saw nothing. */
export interface SensorGap {
  from: string;
  /** Null while it is still going on. */
  to: string | null;
  /** Paused: the same Suricata went on afterwards. Stopped: a new one was started. */
  reason: 'paused' | 'stopped' | 'unknown';
}

export interface SensorHistory {
  /** False until migration 007 was run. */
  available: boolean;
  error: string | null;
  from: string;
  to: string;
  watchedPercent: number | null;
  watching: boolean;
  periods: Array<{ from: string; to: string; packetsDropped: number }>;
  /** Newest first. */
  gaps: SensorGap[];
}

export interface ResponsePlan {
  incidentId: string;
  suggestions: ResponseSuggestion[];
  reason: string | null;
  durationsMinutes: number[];
  firewall: FirewallStatus;
}

export type SelfTestDetector = 'suricata' | 'behavior_model' | 'check_in_timing';

export interface SelfTestHit {
  detector: SelfTestDetector;
  title: string;
  /** Seconds from the first attack packet until the alert would exist on a live sensor. */
  seconds: number;
  count: number;
  techniqueId: string | null;
}

export interface SelfTestScenarioResult {
  id: string;
  name: string;
  description: string;
  origin: string;
  /** null for normal traffic, where silence is the right answer. */
  techniqueId: string | null;
  outcome: 'caught' | 'missed' | 'quiet' | 'false_alarm';
  /** The alerts also name the right MITRE technique. */
  named: boolean;
  packets: number;
  seconds: number;
  hits: SelfTestHit[];
}

export interface SelfTestResult {
  finishedAt: string;
  durationMs: number;
  suricataVersion: string;
  activeRules: number;
  /** Active rules per technique, from the tags of the rule authors. */
  rulesByTechnique: Record<string, number>;
  scenarios: SelfTestScenarioResult[];
}

export type CoverageState = 'caught' | 'missed' | 'untested' | 'blind';

export interface CoverageItem {
  techniqueId: string;
  techniqueName: string;
  tactic: string;
  state: CoverageState;
  rules: number;
  note: string;
}

export interface SelfTestStatus {
  available: boolean;
  reason?: string;
  running: boolean;
  startedAt: string | null;
  error: string | null;
  result: SelfTestResult | null;
  coverage: CoverageItem[];
  /** Examples of techniques that leave no trace in network traffic. */
  outOfSight: Array<{ techniqueId: string; techniqueName: string; tactic: string }>;
}

export interface HoneypotStatus {
  available: boolean;
  reason: string | null;
  state: 'off' | 'starting' | 'on' | 'stopping';
  startedAt: string | null;
  /** Where the decoys can be reached. null while they are off. */
  address: string | null;
  decoys: Array<{ id: string; name: string; port: number }>;
  /** Connections since the last start. Repeated ones do not raise a new alert. */
  visits: number;
  alertsSaved: number;
  /** Not saved yet. They are tried again until it works or the server stops. */
  alertsWaiting: number;
  /** Left out because too many different visitors came at once. */
  alertsSkipped: number;
  lastFinding: { at: string; address: string; event: string } | null;
  error: string | null;
  saveError: string | null;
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
