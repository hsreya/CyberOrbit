import type { SupabaseClient } from '@supabase/supabase-js';

type Row = Record<string, any>;
type DbError = { code: string; message: string };

/** Column defaults the database applies on insert. */
const COLUMN_DEFAULTS: Record<string, Row> = { incidents: { status: 'OPEN' } };

/** In-memory stand-in for the few Supabase calls the server makes. */
export class FakeSupabase {
  tables = new Map<string, Row[]>();
  /** Return an error to make an operation fail. */
  failure: ((table: string, op: string, rows: Row[]) => DbError | null) | null = null;

  rows(table: string): Row[] {
    if (!this.tables.has(table)) this.tables.set(table, []);
    return this.tables.get(table)!;
  }

  get client(): SupabaseClient {
    return {
      from: (table: string) => new Query(this, table),
      rpc: async (name: string, args: Row) => this.rpc(name, args),
    } as unknown as SupabaseClient;
  }

  /** Same behaviour as public.change_incident_status in migration 003. */
  private rpc(name: string, p: Row) {
    const injected = this.failure?.(name, 'rpc', [p]);
    if (injected) return { data: null, error: injected };
    if (name === 'save_alert_feedback') return this.saveFeedback(p);
    const incident = this.rows('incidents').find((r) => r.id === p.p_incident_id);
    if (!incident) return { data: { result: 'not_found' }, error: null };
    if (p.p_expected !== null && p.p_expected !== incident.status) {
      return { data: { result: 'conflict', status: incident.status }, error: null };
    }
    const details = { ...p.p_details, from: incident.status, to: p.p_status };
    incident.status = p.p_status;
    this.add('incident_activity', { incident_id: p.p_incident_id, kind: 'status', actor: p.p_actor, note: p.p_note, details });
    return { data: { result: 'changed', status: p.p_status }, error: null };
  }

  /** Same behaviour as public.save_alert_feedback in migration 006. */
  private saveFeedback(p: Row) {
    const status = ({ real: 'CONFIRMED', false_alarm: 'DISMISSED', undone: 'UNREVIEWED' } as Row)[p.p_verdict];
    const alert = this.rows('anomalies').find((r) => r.id === p.p_alert_id);
    if (!alert) return { data: { result: 'not_found' }, error: null };
    if (alert.status !== p.p_expected || alert.status === status) return { data: { result: 'conflict', status: alert.status }, error: null };
    const own = (id: string) => /^(bcn|beh)-/.test(id);
    const { event, ip, source_type, status: before } = alert;
    const changed = this.rows('anomalies').filter(
      (r) => r === alert || (p.p_similar && !own(alert.id) && !own(r.id) && r.event === event && r.ip === ip && r.source_type === source_type && r.status === before)
    );
    const created_at = new Date().toISOString();
    for (const r of changed) {
      r.status = status;
      this.add('alert_feedback', { alert_id: r.id, event, ip, verdict: p.p_verdict, similar_to: r === alert ? null : alert.id, actor: p.p_actor, note: p.p_note, created_at });
    }
    return { data: { result: 'changed', status, changed: changed.length }, error: null };
  }

  add(table: string, row: Row) {
    const n = this.rows(table).length;
    this.rows(table).push({ id: `row-${n}`, note: '', created_at: new Date(Date.UTC(2026, 0, 1) + n * 1000).toISOString(), ...structuredClone(row) });
  }
}

class Query {
  private filters: Array<(r: Row) => boolean> = [];
  private op = 'select';
  private payload: Row[] = [];
  private options: { onConflict?: string; ignoreDuplicates?: boolean } = {};
  private sort: { column: string; ascending: boolean } | null = null;
  private window: [number, number] = [0, 999];
  private single = false;

  constructor(private db: FakeSupabase, private table: string) {}

  select() { return this; }
  eq(c: string, v: unknown) { this.filters.push((r) => r[c] === v); return this; }
  in(c: string, v: unknown[]) { this.filters.push((r) => v.includes(r[c])); return this; }
  neq(c: string, v: unknown) { this.filters.push((r) => r[c] !== v); return this; }
  lte(c: string, v: string) { this.filters.push((r) => Date.parse(r[c]) <= Date.parse(v)); return this; }
  gte(c: string, v: string) { this.filters.push((r) => Date.parse(r[c]) >= Date.parse(v)); return this; }
  order(column: string, o: { ascending: boolean }) { this.sort = { column, ...o }; return this; }
  limit(n: number) { this.window = [0, n - 1]; return this; }
  range(a: number, b: number) { this.window = [a, b]; return this; }
  maybeSingle() { this.single = true; return this; }
  upsert(rows: Row | Row[], options: { onConflict: string; ignoreDuplicates?: boolean }) {
    this.op = 'upsert';
    this.payload = Array.isArray(rows) ? rows : [rows];
    this.options = options;
    return this;
  }
  insert(rows: Row | Row[]) { this.op = 'insert'; this.payload = Array.isArray(rows) ? rows : [rows]; return this; }
  update(values: Row) { this.op = 'update'; this.payload = [values]; return this; }

  then(resolve: (value: unknown) => unknown) {
    return Promise.resolve(this.run()).then(resolve);
  }

  private run() {
    const fail = (error: DbError) => ({ data: null, count: null, error });
    const injected = this.db.failure?.(this.table, this.op, this.payload);
    if (injected) return fail(injected);
    const rows = this.db.rows(this.table);

    if (this.op === 'insert') {
      this.payload.forEach((row) => this.db.add(this.table, row));
      return { data: null, count: null, error: null };
    }
    if (this.op === 'upsert') {
      const columns = (this.options.onConflict || 'id').split(',');
      const keyOf = (r: Row) => columns.map((c) => r[c]).join('|');
      if (!this.options.ignoreDuplicates && new Set(this.payload.map(keyOf)).size < this.payload.length) {
        return fail({ code: '21000', message: 'ON CONFLICT DO UPDATE cannot affect row a second time' });
      }
      for (const row of this.payload) {
        const existing = rows.find((r) => keyOf(r) === keyOf(row));
        if (!existing) rows.push({ ...COLUMN_DEFAULTS[this.table], ...structuredClone(row) });
        else if (!this.options.ignoreDuplicates) Object.assign(existing, structuredClone(row));
      }
      return { data: null, count: null, error: null };
    }

    const matched = rows.filter((r) => this.filters.every((f) => f(r)));
    if (this.op === 'update') {
      matched.forEach((r) => Object.assign(r, this.payload[0]));
      return { data: matched, count: null, error: null };
    }
    if (this.sort) {
      const { column, ascending } = this.sort;
      matched.sort((a, b) => (Date.parse(a[column]) - Date.parse(b[column])) * (ascending ? 1 : -1));
    }
    const data = matched.slice(this.window[0], this.window[1] + 1);
    return { data: this.single ? data[0] ?? null : data, count: matched.length, error: null };
  }
}
