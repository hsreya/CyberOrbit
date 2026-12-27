-- CyberOrbit Phase 5: incident investigation history.
-- Adds one table and two functions. Does not change existing tables or rows. Safe to run twice.

-- 1. Everything an analyst does to an incident, in order: notes, evidence decisions,
--    status changes and MITRE decisions.
CREATE TABLE IF NOT EXISTS public.incident_activity (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_id TEXT NOT NULL REFERENCES public.incidents (id),  -- an incident with history cannot be deleted
  kind TEXT NOT NULL CHECK (kind IN ('status', 'note', 'evidence', 'mitre', 'merged')),
  actor TEXT NOT NULL CHECK (char_length(btrim(actor)) BETWEEN 1 AND 80),
  note TEXT NOT NULL DEFAULT '' CHECK (char_length(note) <= 4000),
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS idx_incident_activity_incident
  ON public.incident_activity (incident_id, created_at DESC);

-- 2. Only the CyberOrbit server may use it, and it may only read and add. Investigation notes are
--    sensitive, so there is deliberately no policy for the public (anon) key.
ALTER TABLE public.incident_activity ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.incident_activity FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT, INSERT ON public.incident_activity TO service_role;

-- 3. Second lock: history cannot be edited or deleted, whoever asks.
CREATE OR REPLACE FUNCTION public.incident_activity_is_append_only()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
  RAISE EXCEPTION 'incident_activity is append-only: % is not allowed', TG_OP;
END;
$$;

DROP TRIGGER IF EXISTS incident_activity_append_only ON public.incident_activity;
CREATE TRIGGER incident_activity_append_only
  BEFORE UPDATE OR DELETE OR TRUNCATE ON public.incident_activity
  FOR EACH STATEMENT EXECUTE FUNCTION public.incident_activity_is_append_only();

-- 4. Changes a status and records it in one step, so one can never be saved without the other.
--    If somebody else changed the status first, nothing is saved and the current status is returned.
CREATE OR REPLACE FUNCTION public.change_incident_status(
  p_incident_id TEXT,
  p_status TEXT,
  p_expected TEXT,
  p_actor TEXT,
  p_note TEXT,
  p_details JSONB
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = ''
AS $$
DECLARE
  v_current TEXT;
BEGIN
  SELECT status INTO v_current FROM public.incidents WHERE id = p_incident_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('result', 'not_found');
  END IF;
  IF p_expected IS NOT NULL AND v_current <> p_expected THEN
    RETURN jsonb_build_object('result', 'conflict', 'status', v_current);
  END IF;

  UPDATE public.incidents SET status = p_status, updated_at = now() WHERE id = p_incident_id;
  INSERT INTO public.incident_activity (incident_id, kind, actor, note, details)
  VALUES (
    p_incident_id, 'status', p_actor, COALESCE(p_note, ''),
    COALESCE(p_details, '{}'::jsonb) || jsonb_build_object('from', v_current, 'to', p_status)
  );
  RETURN jsonb_build_object('result', 'changed', 'status', p_status);
END;
$$;

REVOKE ALL ON FUNCTION public.change_incident_status(TEXT, TEXT, TEXT, TEXT, TEXT, JSONB)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.change_incident_status(TEXT, TEXT, TEXT, TEXT, TEXT, JSONB)
  TO service_role;

-- 5. Tell the Supabase API about the changes straight away.
NOTIFY pgrst, 'reload schema';
