import dotenv from 'dotenv';
import { createClient } from '@supabase/supabase-js';
import { testSupabaseConnection } from '../src/lib/supabase.ts';

// Load .env.local first (Vite convention), then .env without overriding existing vars
dotenv.config({ path: '.env.local' });
dotenv.config({ path: '.env' });

const EXPECTED_TABLES = [
  'anomalies',
  'traffic_metrics',
  'network_flows',
  'security_rules',
  'threat_vectors',
];

async function runConnectionTest() {
  const url = (process.env.VITE_SUPABASE_URL || '').trim();
  const anonKey = (process.env.VITE_SUPABASE_ANON_KEY || '').trim();

  const looksConfigured =
    url.startsWith('http') &&
    anonKey.length > 0 &&
    !url.toLowerCase().includes('your-project-ref') &&
    !anonKey.toLowerCase().includes('your-supabase-anon-key');

  const client = looksConfigured
    ? createClient(url, anonKey, {
        auth: { persistSession: false, autoRefreshToken: false },
      })
    : null;

  const result = await testSupabaseConnection(EXPECTED_TABLES, client);

  console.log('--- CyberOrbit Supabase Connection Test ---');
  console.log(`Status:     ${result.status.toUpperCase()}`);
  console.log(`Configured: ${result.configured}`);
  console.log(`Reachable:  ${result.reachable}`);
  if (result.latencyMs !== null) {
    console.log(`Latency:    ${result.latencyMs}ms`);
  }
  console.log(`Message:    ${result.message}`);
  console.log('Table check (read-only):');
  for (const t of result.tables) {
    console.log(`  - ${t.table}: ${t.exists ? 'EXISTS' : 'NOT FOUND'}${t.errorCode ? ` (${t.errorCode})` : ''}`);
  }

  if (result.status === 'error') {
    process.exitCode = 1;
  }
}

runConnectionTest();
