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
    return { from: (table: string) => new Query(this, table) } as unknown as SupabaseClient;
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
  update(values: Row) { this.op = 'update'; this.payload = [values]; return this; }

  then(resolve: (value: unknown) => unknown) {
    return Promise.resolve(this.run()).then(resolve);
  }

  private run() {
    const fail = (error: DbError) => ({ data: null, count: null, error });
    const injected = this.db.failure?.(this.table, this.op, this.payload);
    if (injected) return fail(injected);
    const rows = this.db.rows(this.table);

    if (this.op === 'upsert') {
      const key = this.options.onConflict || 'id';
      if (!this.options.ignoreDuplicates && new Set(this.payload.map((r) => r[key])).size < this.payload.length) {
        return fail({ code: '21000', message: 'ON CONFLICT DO UPDATE cannot affect row a second time' });
      }
      for (const row of this.payload) {
        const existing = rows.find((r) => r[key] === row[key]);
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
