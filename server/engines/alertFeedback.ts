import { LIVE_SOURCES, type AlertFeedbackInfo, type AlertFeedbackOverview, type AlertScore } from '../types.ts';
import { database, failure, InvestigationError, text } from './investigation.ts';

/**
 * Analyst feedback. An alert's own status holds the answer: DISMISSED is a false alarm, CONFIRMED and MITIGATED
 * are real. Feedback only changes the order of the list. No alert is ever hidden, changed in severity or deleted.
 */
const MIGRATION = 'supabase/migrations/006_alert_feedback.sql';
const PAGE_SIZE = 1000; // Supabase returns at most this many rows at once
const MAX_PAGES = 20;
const VERDICTS = ['real', 'false_alarm', 'undone'];
const STATUSES = ['UNREVIEWED', 'CONFIRMED', 'MITIGATED', 'DISMISSED'];

type Row = Record<string, any>;
type Tally = { falseAlarms: number; real: number };

/**
 * One false alarm says nothing about the next alert of these: the detectors use one title for many causes,
 * and nobody ever has a reason to touch the honeypot.
 */
const isOwnDetector = (id: string) => /^(bcn|beh|hny)-/.test(id);
const groupOf = (event: string, ip: string) => JSON.stringify([event, ip]);

/** Reads page by page, so one large group marked together cannot push older answers out. */
async function allPages(read: (from: number, to: number) => PromiseLike<{ data: Row[] | null; error: any }>) {
  const rows: Row[] = [];
  for (let page = 0; page < MAX_PAGES; page += 1) {
    const { data, error } = await read(page * PAGE_SIZE, (page + 1) * PAGE_SIZE - 1);
    if (error) return { rows, error };
    rows.push(...(data || []));
    if ((data || []).length < PAGE_SIZE) break;
  }
  return { rows, error: null };
}

async function reviewedAlerts(): Promise<Row[]> {
  const { rows, error } = await allPages((from, to) =>
    database()
      .from('anomalies')
      .select('id,event,ip,status')
      .in('source_type', LIVE_SOURCES)
      .in('status', ['CONFIRMED', 'MITIGATED', 'DISMISSED'])
      .order('observed_at', { ascending: false })
      .order('id')
      .range(from, to)
  );
  if (error) throw failure(error, 'Failed to load reviewed alerts');
  return rows;
}

function tally(rows: Row[], keyOf: (r: Row) => string): Map<string, Tally> {
  const out = new Map<string, Tally>();
  for (const r of rows) {
    const t = out.get(keyOf(r)) ?? { falseAlarms: 0, real: 0 };
    if (r.status === 'DISMISSED') t.falseAlarms += 1;
    else t.real += 1;
    out.set(keyOf(r), t);
  }
  return out;
}

type Rankable = { id: string; event: string; ip: string; severity: string; status: string; sourceType: string };

/**
 * Moves alerts down when the same kind from the same address was a false alarm before and never a real threat.
 * Critical alerts always keep their place. If the feedback cannot be read, the order simply stays as it was.
 */
export async function rankByFeedback<T extends Rankable>(alerts: T[]): Promise<Array<T & { feedback?: AlertFeedbackInfo }>> {
  let groups: Map<string, Tally>;
  try {
    groups = tally((await reviewedAlerts()).filter((r) => !isOwnDetector(r.id)), (r) => groupOf(r.event, r.ip));
  } catch (err) {
    console.warn('[feedback] Alerts are shown in time order:', (err as Error).message);
    return alerts;
  }
  const ranked = alerts.map((a) => {
    const t = a.sourceType === 'suricata_eve' && !isOwnDetector(a.id) ? groups.get(groupOf(a.event, a.ip)) : undefined;
    if (!t) return a;
    const lowered = a.status === 'UNREVIEWED' && a.severity !== 'CRITICAL' && t.falseAlarms > 0 && t.real === 0;
    return { ...a, feedback: { ...t, lowered } };
  });
  const last = (a: T & { feedback?: AlertFeedbackInfo }) => Number(a.status === 'DISMISSED' || Boolean(a.feedback?.lowered));
  return ranked.sort((a, b) => last(a) - last(b)); // stable: newest first within each part
}

export async function saveFeedback(alertId: string, body: Record<string, unknown>) {
  const verdict = body.verdict as string;
  if (!VERDICTS.includes(verdict)) throw new InvestigationError(400, `verdict must be one of ${VERDICTS.join(', ')}.`);
  if (!STATUSES.includes(body.expected as string)) throw new InvestigationError(400, 'expected must be the current status.');
  const actor = text(body.actor, 'Your name', 80);
  // Calling something harmless is the risky answer, so that one needs a reason.
  const note = text(body.note, 'Reason', 4000, verdict === 'false_alarm');
  const { data, error } = await database().rpc('save_alert_feedback', {
    p_alert_id: alertId,
    p_verdict: verdict,
    p_expected: body.expected,
    p_similar: body.similar === true && !isOwnDetector(alertId),
    p_actor: actor,
    p_note: note,
  });
  if (error && ['PGRST202', 'PGRST205', '42883', '42P01'].includes(error.code)) {
    throw new InvestigationError(503, `Feedback is not set up yet. Run ${MIGRATION} in the Supabase SQL Editor.`);
  }
  if (error) throw failure(error, 'Failed to save the feedback');
  if (data?.result === 'not_found') throw new InvestigationError(404, `Alert ${alertId} was not found.`);
  if (data?.result === 'conflict') {
    throw new InvestigationError(409, 'Not saved: someone else changed this alert in the meantime.', { status: data.status });
  }
  return { saved: true, status: data.status, changed: data.changed };
}

/** How often each kind of alert was right, and the latest answers. */
export async function getFeedbackOverview(): Promise<AlertFeedbackOverview> {
  const [reviewed, recent] = await Promise.all([
    reviewedAlerts(),
    allPages((from, to) =>
      database()
        .from('alert_feedback')
        .select('alert_id,event,verdict,similar_to,actor,note,created_at')
        .order('created_at', { ascending: false })
        .order('id')
        .range(from, to)
    ),
  ]);
  const scores: AlertScore[] = [...tally(reviewed, (r) => r.event)]
    .map(([event, t]) => ({ event, ...t }))
    .sort((a, b) => b.falseAlarms + b.real - (a.falseAlarms + a.real));
  const rows = recent.rows;
  const together = new Map<string, number>();
  const batch = (id: string, r: Row) => `${id}|${r.created_at}`;
  for (const r of rows) if (r.similar_to) together.set(batch(r.similar_to, r), (together.get(batch(r.similar_to, r)) ?? 0) + 1);
  return {
    available: !recent.error,
    error: recent.error ? `The history is not set up yet. Run ${MIGRATION} in the Supabase SQL Editor.` : null,
    scores,
    recent: rows
      .filter((r) => !r.similar_to)
      .slice(0, 10)
      .map((r) => ({ event: r.event, verdict: r.verdict, actor: r.actor, note: r.note, at: r.created_at, alerts: 1 + (together.get(batch(r.alert_id, r)) ?? 0) })),
  };
}
