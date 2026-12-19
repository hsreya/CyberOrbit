-- CyberOrbit Phase 1 Additive Migration
-- Safe to run manually in Supabase SQL Editor.
-- Non-destructive: uses CREATE TABLE IF NOT EXISTS and preserves all existing tables and rows
-- (traffic_metrics, security_rules, threat_vectors).

-- 1. Core Anomalies & Network Flows (if not yet created in public schema)
CREATE TABLE IF NOT EXISTS public.anomalies (
  id TEXT PRIMARY KEY,
  severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
  event TEXT NOT NULL,
  ip TEXT NOT NULL,
  asset TEXT NOT NULL,
  "timestamp" TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'UNREVIEWED' CHECK (status IN ('UNREVIEWED', 'CONFIRMED', 'MITIGATED', 'DISMISSED')),
  confidence NUMERIC(5,2) NOT NULL DEFAULT 0,
  payload_snippet TEXT NOT NULL DEFAULT '',
  geo_origin TEXT NOT NULL DEFAULT 'Unknown',
  cve_id TEXT,
  attack_vector TEXT,
  source_type TEXT NOT NULL DEFAULT 'suricata_eve' CHECK (source_type IN ('suricata_eve', 'simulated', 'manual')),
  src_port INTEGER,
  dest_port INTEGER,
  proto TEXT,
  suricata_event_id TEXT,
  observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_anomalies_observed_at ON public.anomalies (observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_anomalies_ip_asset ON public.anomalies (ip, asset);
CREATE INDEX IF NOT EXISTS idx_anomalies_status ON public.anomalies (status);

CREATE TABLE IF NOT EXISTS public.network_flows (
  id TEXT PRIMARY KEY,
  dedupe_key TEXT UNIQUE,
  source_ip TEXT NOT NULL,
  dest_ip TEXT,
  source_port INTEGER,
  dest_port INTEGER NOT NULL,
  protocol TEXT NOT NULL,
  bytes BIGINT NOT NULL DEFAULT 0,
  packets INTEGER NOT NULL DEFAULT 0,
  node TEXT NOT NULL DEFAULT 'suricata-sensor',
  status TEXT NOT NULL DEFAULT 'ESTABLISHED',
  flow_id TEXT,
  source_type TEXT NOT NULL DEFAULT 'suricata_eve',
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_network_flows_recorded_at ON public.network_flows (recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_network_flows_src_dest ON public.network_flows (source_ip, dest_ip);

-- 2. Suricata EVE JSON Ingested Events
CREATE TABLE IF NOT EXISTS public.suricata_events (
  id TEXT PRIMARY KEY,
  dedupe_key TEXT NOT NULL UNIQUE,
  event_timestamp TIMESTAMPTZ NOT NULL,
  event_type TEXT NOT NULL,
  flow_id TEXT,
  src_ip TEXT NOT NULL,
  src_port INTEGER,
  dest_ip TEXT NOT NULL,
  dest_port INTEGER,
  proto TEXT NOT NULL DEFAULT 'TCP',
  app_proto TEXT,
  severity TEXT NOT NULL DEFAULT 'LOW' CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
  signature TEXT,
  signature_id INTEGER,
  category TEXT,
  action TEXT,
  asset TEXT NOT NULL,
  origin_type TEXT NOT NULL DEFAULT 'suricata_eve' CHECK (origin_type IN ('suricata_eve', 'simulated')),
  raw_eve JSONB NOT NULL,
  ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_suricata_events_ts ON public.suricata_events (event_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_suricata_events_src_dest ON public.suricata_events (src_ip, dest_ip);
CREATE INDEX IF NOT EXISTS idx_suricata_events_type ON public.suricata_events (event_type);

-- 3. Attack Chain Intelligence: Incidents & Causal Graph Relationships
CREATE TABLE IF NOT EXISTS public.incidents (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED')),
  severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
  correlation_score NUMERIC(5,2) NOT NULL DEFAULT 0,
  ml_confidence NUMERIC(5,2),
  affected_assets TEXT[] NOT NULL DEFAULT '{}',
  source_ips TEXT[] NOT NULL DEFAULT '{}',
  mitre_tactics TEXT[] NOT NULL DEFAULT '{}',
  mitre_techniques JSONB NOT NULL DEFAULT '[]'::jsonb,
  observed_stages TEXT[] NOT NULL DEFAULT '{}',
  inferred_stages TEXT[] NOT NULL DEFAULT '{}',
  event_count INTEGER NOT NULL DEFAULT 0,
  origin_type TEXT NOT NULL DEFAULT 'correlated' CHECK (origin_type IN ('suricata_eve', 'simulated', 'mixed', 'correlated')),
  first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON public.incidents (last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON public.incidents (severity);

CREATE TABLE IF NOT EXISTS public.incident_relationships (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES public.incidents(id) ON DELETE CASCADE,
  source_node_id TEXT NOT NULL,
  source_node_type TEXT NOT NULL CHECK (source_node_type IN ('ip', 'asset', 'event', 'alert', 'incident')),
  source_label TEXT NOT NULL,
  target_node_id TEXT NOT NULL,
  target_node_type TEXT NOT NULL CHECK (target_node_type IN ('ip', 'asset', 'event', 'alert', 'incident')),
  target_label TEXT NOT NULL,
  relationship_type TEXT NOT NULL,
  stage_kind TEXT NOT NULL DEFAULT 'observed' CHECK (stage_kind IN ('observed', 'inferred')),
  mitre_technique_id TEXT,
  mitre_technique_name TEXT,
  evidence_summary TEXT NOT NULL,
  evidence_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
  correlation_weight NUMERIC(5,2) NOT NULL DEFAULT 0,
  edge_source TEXT NOT NULL,
  observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_incident_rel_incident ON public.incident_relationships (incident_id);
CREATE INDEX IF NOT EXISTS idx_incident_rel_observed_at ON public.incident_relationships (observed_at ASC);

-- 4. Genuine Sensor Health Tracking
CREATE TABLE IF NOT EXISTS public.sensor_health (
  sensor_name TEXT PRIMARY KEY,
  sensor_type TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('healthy', 'degraded', 'offline', 'unconfigured', 'error')),
  last_heartbeat TIMESTAMPTZ,
  events_ingested INTEGER NOT NULL DEFAULT 0,
  processing_failures INTEGER NOT NULL DEFAULT 0,
  event_lag_ms INTEGER,
  last_error TEXT,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. Row Level Security (RLS)
-- Read access for authenticated & anon dashboard clients; writes restricted to backend service_role.
ALTER TABLE public.anomalies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.network_flows ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.suricata_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incident_relationships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sensor_health ENABLE ROW LEVEL SECURITY;

DO $$
DECLARE
  tbl TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY[
    'anomalies',
    'network_flows',
    'suricata_events',
    'incidents',
    'incident_relationships',
    'sensor_health'
  ]
  LOOP
    EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', tbl || '_select_policy', tbl);
    EXECUTE format(
      'CREATE POLICY %I ON public.%I FOR SELECT TO anon, authenticated USING (true)',
      tbl || '_select_policy',
      tbl
    );
  END LOOP;
END $$;
