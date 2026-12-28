-- CyberOrbit Phase 8: sensor health history.
-- Adds one table. Changes no existing table or row. Safe to run twice.

BEGIN;

-- One row per stretch of time in which the sensor was running without a break.
CREATE TABLE IF NOT EXISTS public.sensor_uptime (
  sensor_name TEXT NOT NULL,
  started_at TIMESTAMPTZ NOT NULL,
  ended_at TIMESTAMPTZ NOT NULL,
  process_started_at TIMESTAMPTZ,  -- the same value on both sides of a break means: paused, not restarted
  packets_dropped BIGINT NOT NULL DEFAULT 0 CHECK (packets_dropped >= 0),
  drop_counter BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (sensor_name, started_at),
  CHECK (ended_at >= started_at)
);

-- Only the server may read and write. It cannot delete history.
ALTER TABLE public.sensor_uptime ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.sensor_uptime FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT, INSERT, UPDATE ON public.sensor_uptime TO service_role;

COMMIT;

NOTIFY pgrst, 'reload schema';

-- Expected: true, false, false
SELECT
  has_table_privilege('service_role', 'public.sensor_uptime', 'INSERT') AS uptime_can_save,
  has_table_privilege('service_role', 'public.sensor_uptime', 'DELETE') AS uptime_can_delete,
  has_table_privilege('anon', 'public.sensor_uptime', 'SELECT, INSERT, UPDATE, DELETE') AS uptime_public;
