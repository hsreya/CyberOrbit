import { checkBackendSupabaseHealth } from '../server/db/supabaseAdmin.ts';

// Read-only. Uses the server's own connection, because the public key can no longer read anything.
const health = await checkBackendSupabaseHealth();
console.log('--- CyberOrbit Supabase Connection Test ---');
console.log(`Configured:  ${health.configured}`);
console.log(`Service key: ${health.hasServiceRoleKey ? 'set' : 'MISSING (SUPABASE_SERVICE_ROLE_KEY)'}`);
console.log(`Reachable:   ${health.reachable}`);
if (health.error) console.log(`Problem:     ${health.error}`);
for (const [table, t] of Object.entries(health.tables)) {
  console.log(`  - ${table}: ${t.exists ? `${t.count ?? '?'} rows` : `NOT READABLE (${t.errorCode ?? t.error})`}`);
}
if (!health.reachable || Object.values(health.tables).some((t) => !t.exists)) process.exitCode = 1;
