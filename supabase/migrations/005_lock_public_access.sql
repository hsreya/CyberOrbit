-- CyberOrbit Phase 9 (security): the public key can no longer read or change anything.
-- Only the CyberOrbit server, which holds the service-role key, uses the database.
-- Deletes no rows and no tables. Safe to run twice.
-- Do not run migration 001 again afterwards: it would create its public read policies again.

BEGIN;

-- 1. Take every permission on existing tables, views and counters away from the public roles.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, anon, authenticated;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, anon, authenticated;

-- 2. Second lock: row level security on every table, without the public read policies of migration 001.
DO $$
DECLARE
  t RECORD;
BEGIN
  FOR t IN
    SELECT c.relname FROM pg_class c
    WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p')
  LOOP
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t.relname);
    EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', t.relname || '_select_policy', t.relname);
  END LOOP;
END $$;

-- 3. Tables created later in the SQL Editor start closed too.
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM anon, authenticated;
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM anon, authenticated;

COMMIT;

NOTIFY pgrst, 'reload schema';

-- 4. Check. "still_open" and "risky_functions" must be 0, and "server_can_read" must equal "tables".
SELECT
  count(*) AS tables,
  count(*) FILTER (
    WHERE has_table_privilege('anon', c.oid, 'SELECT, INSERT, UPDATE, DELETE')
       OR has_table_privilege('authenticated', c.oid, 'SELECT, INSERT, UPDATE, DELETE')
  ) AS still_open,
  count(*) FILTER (WHERE has_table_privilege('service_role', c.oid, 'SELECT')) AS server_can_read,
  (SELECT count(*) FROM pg_proc p
    WHERE p.pronamespace = 'public'::regnamespace AND p.prosecdef
      AND has_function_privilege('anon', p.oid, 'EXECUTE')) AS risky_functions
FROM pg_class c
WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm');
