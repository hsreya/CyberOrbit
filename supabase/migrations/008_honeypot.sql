-- CyberOrbit Phase 8: honeypot alerts.
-- Lets an alert name the honeypot as its source. Changes no existing row. Safe to run twice.

BEGIN;

-- 1. Remove the old list of allowed sources, whatever its name is.
DO $$
DECLARE
  c RECORD;
BEGIN
  FOR c IN
    SELECT con.conname
    FROM pg_constraint con
    JOIN pg_attribute att ON att.attrelid = con.conrelid AND att.attname = 'source_type'
    WHERE con.conrelid = 'public.anomalies'::regclass AND con.contype = 'c' AND con.conkey = ARRAY[att.attnum]
  LOOP
    EXECUTE format('ALTER TABLE public.anomalies DROP CONSTRAINT %I', c.conname);
  END LOOP;
END $$;

-- 2. The same list, with the honeypot added.
ALTER TABLE public.anomalies
  ADD CONSTRAINT anomalies_source_type_check
  CHECK (source_type IN ('suricata_eve', 'simulated', 'manual', 'honeypot'));

COMMIT;

-- 3. Check. It should show: true, 1, and your number of alerts (70 or more)
SELECT
  bool_or(pg_get_constraintdef(oid) LIKE '%honeypot%') AS honeypot_allowed,
  count(*) AS source_rules,
  (SELECT count(*) FROM public.anomalies) AS alerts_kept
FROM pg_constraint
WHERE conrelid = 'public.anomalies'::regclass AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%source_type%';
