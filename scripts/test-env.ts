// Import this first in every test. It guarantees tests never load real credentials.
process.env.CYBERORBIT_TEST = '1';
for (const key of Object.keys(process.env)) {
  if (/SUPABASE|GEMINI|^SURICATA_|^ABUSEIPDB_|^VIRUSTOTAL_|^OTX_/.test(key)) delete process.env[key];
}
process.env.CYBERORBIT_API_TOKEN = 'test-only-token-0123456789abcdef';
