-- CyberOrbit Phase 8: analyst feedback on alerts.
-- Adds one table and one function. Changes no existing table or row. Safe to run twice.

BEGIN;

-- 1. Who marked which alert, and why. The alert's title and address are copied, so an entry stays readable.
CREATE TABLE IF NOT EXISTS public.alert_feedback (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  alert_id TEXT NOT NULL,
  event TEXT NOT NULL,
  ip TEXT NOT NULL,
  verdict TEXT NOT NULL CHECK (verdict IN ('real', 'false_alarm', 'undone')),
  similar_to TEXT,  -- set when the alert was marked together with another one
  actor TEXT NOT NULL CHECK (char_length(btrim(actor)) BETWEEN 1 AND 80),
  note TEXT NOT NULL DEFAULT '' CHECK (char_length(note) <= 4000),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_alert_feedback_created ON public.alert_feedback (created_at DESC);

-- 2. Only the CyberOrbit server may use it, and it may only read and add.
ALTER TABLE public.alert_feedback ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.alert_feedback FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT, INSERT ON public.alert_feedback TO service_role;

-- 3. Changes the alert and records it in one step, so one can never be saved without the other.
CREATE OR REPLACE FUNCTION public.save_alert_feedback(
  p_alert_id TEXT,
  p_verdict TEXT,
  p_expected TEXT,
  p_similar BOOLEAN,
  p_actor TEXT,
  p_note TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = ''
AS $$
DECLARE
  v_alert RECORD;
  v_new TEXT;
  v_similar BOOLEAN;
  v_changed INTEGER;
BEGIN
  v_new := CASE p_verdict WHEN 'real' THEN 'CONFIRMED' WHEN 'false_alarm' THEN 'DISMISSED' WHEN 'undone' THEN 'UNREVIEWED' END;
  IF v_new IS NULL THEN
    RAISE EXCEPTION 'unknown verdict';
  END IF;

  SELECT a.event, a.ip, a.status, a.source_type INTO v_alert
  FROM public.anomalies a WHERE a.id = p_alert_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('result', 'not_found');
  END IF;
  IF v_alert.status <> p_expected OR v_alert.status = v_new THEN
    RETURN jsonb_build_object('result', 'conflict', 'status', v_alert.status);
  END IF;

  -- CyberOrbit's own detectors (bcn-, beh-) use one title for many causes, so those are always marked one by one.
  v_similar := COALESCE(p_similar, FALSE) AND p_alert_id !~ '^(bcn|beh)-';

  WITH changed AS (
    UPDATE public.anomalies a SET status = v_new
    WHERE a.id = p_alert_id
       OR (v_similar AND a.event = v_alert.event AND a.ip = v_alert.ip AND a.source_type = v_alert.source_type
           AND a.status = v_alert.status AND a.id !~ '^(bcn|beh)-')
    RETURNING a.id, a.event, a.ip
  )
  INSERT INTO public.alert_feedback (alert_id, event, ip, verdict, similar_to, actor, note)
  SELECT c.id, c.event, c.ip, p_verdict, CASE WHEN c.id = p_alert_id THEN NULL ELSE p_alert_id END, p_actor, COALESCE(p_note, '')
  FROM changed c;
  GET DIAGNOSTICS v_changed = ROW_COUNT;

  RETURN jsonb_build_object('result', 'changed', 'status', v_new, 'changed', v_changed);
END;
$$;

REVOKE ALL ON FUNCTION public.save_alert_feedback(TEXT, TEXT, TEXT, BOOLEAN, TEXT, TEXT) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.save_alert_feedback(TEXT, TEXT, TEXT, BOOLEAN, TEXT, TEXT) TO service_role;

COMMIT;

NOTIFY pgrst, 'reload schema';

-- 4. Check. It should show: true, false, true, false
SELECT
  has_table_privilege('service_role', 'public.alert_feedback', 'INSERT') AS server_can_add,
  has_table_privilege('service_role', 'public.alert_feedback', 'UPDATE, DELETE') AS server_can_change,
  has_function_privilege('service_role', 'public.save_alert_feedback(text, text, text, boolean, text, text)', 'EXECUTE') AS server_can_save,
  has_table_privilege('anon', 'public.alert_feedback', 'SELECT, INSERT, UPDATE, DELETE') AS public_can_use;
