import { createClient, type SupabaseClient } from '@supabase/supabase-js';

const PLACEHOLDER_MARKERS = [
  'your-project-ref',
  'your-supabase-anon-key',
  'your_supabase_url',
  'your_supabase_anon_key',
  'my_supabase',
];

function readEnvValue(viteValue: string | undefined, nodeKey: string): string {
  if (typeof viteValue === 'string' && viteValue.trim().length > 0) {
    return viteValue.trim();
  }
  if (typeof process !== 'undefined' && process.env && typeof process.env[nodeKey] === 'string') {
    return (process.env[nodeKey] || '').trim();
  }
  return '';
}

function isPlaceholder(value: string): boolean {
  const lower = value.toLowerCase();
  return PLACEHOLDER_MARKERS.some((marker) => lower.includes(marker));
}

function isValidHttpUrl(value: string): boolean {
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

const rawUrl = readEnvValue(
  typeof import.meta !== 'undefined' && import.meta.env
    ? import.meta.env.VITE_SUPABASE_URL
    : undefined,
  'VITE_SUPABASE_URL'
);

const rawAnonKey = readEnvValue(
  typeof import.meta !== 'undefined' && import.meta.env
    ? import.meta.env.VITE_SUPABASE_ANON_KEY
    : undefined,
  'VITE_SUPABASE_ANON_KEY'
);

export const isSupabaseConfigured =
  rawUrl.length > 0 &&
  rawAnonKey.length > 0 &&
  !isPlaceholder(rawUrl) &&
  !isPlaceholder(rawAnonKey) &&
  isValidHttpUrl(rawUrl);

/**
 * Browser-safe Supabase client using only the public anon key.
 * Returns null until VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY are configured.
 */
export const supabase: SupabaseClient | null = isSupabaseConfigured
  ? createClient(rawUrl, rawAnonKey, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
      },
    })
  : null;

export type SupabaseConnectionStatus =
  | 'connected'
  | 'table_missing'
  | 'unconfigured'
  | 'error';

export interface TableCheckResult {
  table: string;
  exists: boolean;
  errorCode?: string;
}

export interface SupabaseConnectionResult {
  status: SupabaseConnectionStatus;
  configured: boolean;
  reachable: boolean;
  latencyMs: number | null;
  tables: TableCheckResult[];
  message: string;
}

const DEFAULT_TABLES_TO_CHECK = ['anomalies'];

function isMissingTableError(code?: string, message?: string): boolean {
  if (code === 'PGRST205' || code === '42P01') {
    return true;
  }
  const msg = (message || '').toLowerCase();
  return (
    msg.includes('could not find the table') ||
    msg.includes('relation') && msg.includes('does not exist')
  );
}

/**
 * Lightweight read-only connection & table-existence check against Supabase.
 * Does not create or mutate any database tables.
 */
export async function testSupabaseConnection(
  tablesToCheck: string[] = DEFAULT_TABLES_TO_CHECK,
  client: SupabaseClient | null = supabase
): Promise<SupabaseConnectionResult> {
  if (!client) {
    return {
      status: 'unconfigured',
      configured: false,
      reachable: false,
      latencyMs: null,
      tables: tablesToCheck.map((table) => ({ table, exists: false })),
      message: 'VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY are not configured.',
    };
  }

  const startedAt = Date.now();

  try {
    const tableResults: TableCheckResult[] = [];
    let hardError: string | null = null;

    for (const table of tablesToCheck) {
      const { error, status } = await client
        .from(table)
        .select('*', { count: 'exact' })
        .limit(1);

      if (!error) {
        tableResults.push({ table, exists: true });
      } else if (status === 404 || isMissingTableError(error.code, error.message)) {
        tableResults.push({
          table,
          exists: false,
          errorCode: error.code || '404',
        });
      } else {
        hardError = error.message || `HTTP ${status}`;
        tableResults.push({
          table,
          exists: false,
          errorCode: error.code || String(status),
        });
        break;
      }
    }

    const latencyMs = Date.now() - startedAt;

    if (hardError) {
      return {
        status: 'error',
        configured: true,
        reachable: false,
        latencyMs,
        tables: tableResults,
        message: `Supabase connection error: ${hardError}`,
      };
    }

    const missing = tableResults.filter((t) => !t.exists).map((t) => t.table);
    if (missing.length > 0) {
      return {
        status: 'table_missing',
        configured: true,
        reachable: true,
        latencyMs,
        tables: tableResults,
        message: `Supabase reachable (${latencyMs}ms); missing tables: ${missing.join(', ')}`,
      };
    }

    return {
      status: 'connected',
      configured: true,
      reachable: true,
      latencyMs,
      tables: tableResults,
      message: `Supabase connected (${latencyMs}ms)`,
    };
  } catch (err: unknown) {
    const latencyMs = Date.now() - startedAt;
    const message = err instanceof Error ? err.message : 'Network error';
    return {
      status: 'error',
      configured: true,
      reachable: false,
      latencyMs,
      tables: tablesToCheck.map((table) => ({ table, exists: false })),
      message: `Supabase connection failed: ${message}`,
    };
  }
}
