export type DatabaseStatus = 'connected' | 'table_missing' | 'unconfigured' | 'error';

export interface DatabaseHealth {
  status: DatabaseStatus;
  message: string;
}

const MESSAGES: Record<DatabaseStatus, string> = {
  connected: 'Database connected',
  table_missing: 'Database reachable, but its tables are missing',
  unconfigured: 'Database not configured on the server',
  error: 'Database not reachable',
};

/** Asks the server. The browser itself has no database key. */
export async function checkHealth(): Promise<{ api: boolean; database: DatabaseHealth }> {
  try {
    const res = await fetch('/api/health');
    const status = (await res.json()).database as DatabaseStatus;
    if (res.ok && MESSAGES[status]) return { api: true, database: { status, message: MESSAGES[status] } };
    return { api: res.ok, database: { status: 'error', message: 'Database status unknown' } };
  } catch {
    return { api: false, database: { status: 'error', message: 'Database status unknown, server not reachable' } };
  }
}
