-- CyberOrbit Phase 3: saved threat intelligence answers.
-- Adds one new table. Does not change or read any existing table. Safe to run twice.

CREATE TABLE IF NOT EXISTS public.threat_intel_cache (
  id TEXT PRIMARY KEY,                       -- "<provider>:<indicator>"
  indicator TEXT NOT NULL,
  indicator_type TEXT NOT NULL CHECK (indicator_type IN ('ip', 'domain')),
  provider TEXT NOT NULL CHECK (provider IN ('abuseipdb', 'virustotal', 'otx')),
  verdict TEXT NOT NULL CHECK (verdict IN ('malicious', 'suspicious', 'not_flagged', 'no_data')),
  result JSONB NOT NULL,
  checked_at TIMESTAMPTZ NOT NULL
);

-- Only the CyberOrbit server may read or write it. It shows what your analysts looked up,
-- so there is deliberately no policy for the public (anon) key.
ALTER TABLE public.threat_intel_cache ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.threat_intel_cache FROM anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.threat_intel_cache TO service_role;

-- Tell the Supabase API about the new table straight away.
NOTIFY pgrst, 'reload schema';
