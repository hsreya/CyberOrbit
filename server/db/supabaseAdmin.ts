import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import dotenv from 'dotenv';
import type { PersistenceStatus } from '../types.ts';

let envLoaded = false;

export function loadServerEnv() {
  if (envLoaded) return;
  envLoaded = true;
  // Tests set this so they can never pick up real credentials.
  if (process.env.CYBERORBIT_TEST === '1') return;
  dotenv.config({ path: '.env.local' });
  dotenv.config({ path: '.env' });
}

export interface SupabaseClientsInfo {
  configured: boolean;
  hasServiceRoleKey: boolean;
  url: string;
  readClient: SupabaseClient | null;
  writeClient: SupabaseClient | null;
}

let testClients: SupabaseClientsInfo | null = null;
let cached: { key: string; info: SupabaseClientsInfo } | null = null;

export function setSupabaseClientsForTest(client: SupabaseClient | null) {
  testClients = client && {
    configured: true,
    hasServiceRoleKey: true,
    url: 'memory://test',
    readClient: client,
    writeClient: client,
  };
}

export function getSupabaseClients(): SupabaseClientsInfo {
  if (testClients) return testClients;
  loadServerEnv();
  const url = (process.env.SUPABASE_URL || process.env.VITE_SUPABASE_URL || '').trim();
  const anonKey = (process.env.SUPABASE_ANON_KEY || process.env.VITE_SUPABASE_ANON_KEY || '').trim();
  const serviceRoleKey = (process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();

  const cacheKey = [url, anonKey, serviceRoleKey].join('|');
  if (cached?.key === cacheKey) return cached.info;

  const validUrl = url.startsWith('http');
  const readKey = serviceRoleKey || anonKey;
  const readClient =
    validUrl && readKey.length > 0
      ? createClient(url, readKey, {
          auth: { persistSession: false, autoRefreshToken: false },
        })
      : null;

  const writeClient =
    validUrl && serviceRoleKey.length > 0
      ? createClient(url, serviceRoleKey, {
          auth: { persistSession: false, autoRefreshToken: false },
        })
      : null;

  const info: SupabaseClientsInfo = {
    configured: validUrl && readKey.length > 0,
    hasServiceRoleKey: validUrl && serviceRoleKey.length > 0,
    url,
    readClient,
    writeClient,
  };
  cached = { key: cacheKey, info };
  return info;
}

export function missingWriteClientStatus(reason?: string): PersistenceStatus {
  const { configured, hasServiceRoleKey } = getSupabaseClients();
  if (!configured) {
    return {
      persisted: false,
      target: 'supabase',
      errorCode: 'SUPABASE_UNCONFIGURED',
      error: reason || 'SUPABASE_URL / VITE_SUPABASE_URL and key are not configured.',
      hint: 'Set VITE_SUPABASE_URL, VITE_SUPABASE_ANON_KEY, and SUPABASE_SERVICE_ROLE_KEY in .env.local.',
    };
  }
  if (!hasServiceRoleKey) {
    return {
      persisted: false,
      target: 'supabase',
      errorCode: 'MISSING_SERVICE_ROLE_KEY',
      error:
        reason ||
        'Server-side Supabase writes require SUPABASE_SERVICE_ROLE_KEY (RLS protects tables against anonymous writes).',
      hint: 'Add SUPABASE_SERVICE_ROLE_KEY to .env.local (never prefix with VITE_) and run supabase/migrations/001_phase1_suricata_and_attack_chains.sql.',
    };
  }
  return {
    persisted: false,
    target: 'supabase',
    errorCode: 'SUPABASE_WRITE_UNAVAILABLE',
    error: reason || 'Supabase write client is unavailable.',
  };
}

export function formatSupabaseError(
  error: { code?: string; message?: string; hint?: string } | null | undefined,
  context: string
): PersistenceStatus {
  return {
    persisted: false,
    target: 'supabase',
    errorCode: error?.code || 'SUPABASE_ERROR',
    error: `${context}: ${error?.message || 'Unknown database error'}`,
    hint:
      error?.code === '42501'
        ? 'The public key may not read this table. Set SUPABASE_SERVICE_ROLE_KEY on the server.'
        : error?.code === 'PGRST205' || error?.code === '42P01'
        ? 'Run supabase/migrations/001_phase1_suricata_and_attack_chains.sql in your Supabase SQL Editor.'
        : error?.hint || undefined,
  };
}

export async function checkBackendSupabaseHealth(): Promise<{
  configured: boolean;
  hasServiceRoleKey: boolean;
  reachable: boolean;
  tables: Record<string, { exists: boolean; count?: number | null; errorCode?: string; error?: string }>;
  error?: string;
}> {
  const { configured, hasServiceRoleKey, readClient } = getSupabaseClients();
  const tablesToCheck = [
    'traffic_metrics',
    'security_rules',
    'threat_vectors',
    'anomalies',
    'network_flows',
    'suricata_events',
    'incidents',
    'incident_relationships',
    'sensor_health',
  ];

  if (!readClient) {
    return {
      configured,
      hasServiceRoleKey,
      reachable: false,
      tables: {},
      error: 'Supabase client is not configured.',
    };
  }

  const tables: Record<string, { exists: boolean; count?: number | null; errorCode?: string; error?: string }> = {};
  let reachable = true;
  let globalError: string | undefined;

  for (const table of tablesToCheck) {
    try {
      const { error, count, status } = await readClient
        .from(table)
        .select('*', { count: 'exact' })
        .limit(1);

      if (!error) {
        tables[table] = { exists: true, count };
      } else if (
        status === 404 ||
        error.code === 'PGRST205' ||
        error.code === '42P01' ||
        error.message.toLowerCase().includes('could not find the table')
      ) {
        tables[table] = { exists: false, errorCode: error.code || '404', error: error.message };
      } else {
        reachable = false;
        globalError = error.message;
        tables[table] = { exists: false, errorCode: error.code || String(status), error: error.message };
      }
    } catch (err: unknown) {
      reachable = false;
      globalError = err instanceof Error ? err.message : 'Network error';
      tables[table] = { exists: false, error: globalError };
    }
  }

  return {
    configured,
    hasServiceRoleKey,
    reachable,
    tables,
    error: globalError,
  };
}
