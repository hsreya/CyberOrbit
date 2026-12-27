-- CyberOrbit Phase 7: response decisions in the incident history.
-- Allows one more kind of entry, 'response', in incident_activity. No table, row or permission changes.
-- Safe to run twice.

BEGIN;

ALTER TABLE public.incident_activity DROP CONSTRAINT IF EXISTS incident_activity_kind_check;
ALTER TABLE public.incident_activity ADD CONSTRAINT incident_activity_kind_check
  CHECK (kind IN ('status', 'note', 'evidence', 'mitre', 'merged', 'response'));

COMMIT;

-- Shows the result. Exactly one row should appear, and it should include 'response'.
SELECT conname, pg_get_constraintdef(oid) AS definition
FROM pg_constraint
WHERE conrelid = 'public.incident_activity'::regclass
  AND contype = 'c'
  AND pg_get_constraintdef(oid) LIKE '%merged%';
