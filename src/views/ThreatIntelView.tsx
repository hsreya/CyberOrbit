import React, { useCallback, useEffect, useState } from 'react';
import { Database, Download, ExternalLink, Search, ShieldAlert } from 'lucide-react';
import type {
  ObservedIndicator,
  ThreatCacheStatus,
  ThreatProviderResult,
  ThreatProviderStatus,
  ThreatReport,
} from '../types';
import { apiGet, TOKEN_SAVED_EVENT } from '../lib/api';
import { lookupThreat, toStixBundle, VERDICT_LABEL, VERDICT_STYLE } from '../lib/threatIntel';

const CARD = 'bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm';
const TH = 'text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase';

const Verdict: React.FC<{ verdict: ThreatReport['verdict'] }> = ({ verdict }) => (
  <span
    className={`inline-block text-[11px] font-extrabold px-2.5 py-1 rounded-full whitespace-nowrap ${VERDICT_STYLE[verdict]}`}
  >
    {VERDICT_LABEL[verdict]}
  </span>
);

const SourceCard: React.FC<{ result: ThreatProviderResult }> = ({ result }) => (
  <section className="bg-[#f7faf9] rounded-2xl p-4 border border-[#d4deda] text-xs text-[#253835]">
    <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
      <h4 className="font-bold text-sm m-0">{result.name}</h4>
      {result.verdict && <Verdict verdict={result.verdict} />}
    </div>
    <p className="m-0 mb-2">{result.summary}</p>
    {result.error && <p className="m-0 mb-2 font-bold text-[#8a5f0f]">{result.error}</p>}
    {result.retryAt && (
      <p className="m-0 mb-2">Try again after {new Date(result.retryAt).toLocaleTimeString()}.</p>
    )}
    {result.facts.length > 0 && (
      <dl className="m-0 mb-2 flex flex-col gap-1.5">
        {result.facts.map((f) => (
          <div key={f.label}>
            <dt className="text-[11px] text-[#6c8582]">{f.label}</dt>
            <dd className="m-0 break-words min-w-0">{f.value}</dd>
          </div>
        ))}
      </dl>
    )}
    {result.checkedAt && (
      <p className="m-0 text-[11px] text-[#6c8582]">
        Checked {new Date(result.checkedAt).toLocaleString()}
        {result.cached ? ' (saved answer)' : ''}
      </p>
    )}
    {result.status !== 'not_supported' && (
      <a
        href={result.link}
        target="_blank"
        rel="noopener noreferrer"
        className="inline-flex items-center gap-1 mt-1 text-[11px] text-[#1565a8]"
      >
        Open in {result.name} <ExternalLink className="w-3 h-3" />
      </a>
    )}
  </section>
);

export const ThreatIntelView: React.FC = () => {
  const [query, setQuery] = useState('');
  const [report, setReport] = useState<ThreatReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [sources, setSources] = useState<ThreatProviderStatus[]>([]);
  const [observed, setObserved] = useState<ObservedIndicator[] | null>(null);
  const [observedError, setObservedError] = useState<string | null>(null);
  const [cache, setCache] = useState<ThreatCacheStatus | null>(null);

  const load = useCallback(async () => {
    try {
      const [status, seen] = await Promise.all([
        apiGet('/api/threat-intel/status').then((r) => r.json()),
        apiGet('/api/threat-intel/indicators').then((r) => r.json()),
      ]);
      setSources(status.providers || []);
      setObserved(seen.error ? null : seen.indicators);
      setObservedError(seen.error || null);
      setCache(seen.cache || null);
    } catch {
      setObservedError('Stored records could not be loaded: server not reachable.');
    }
  }, []);

  useEffect(() => {
    load();
    window.addEventListener(TOKEN_SAVED_EVENT, load);
    return () => window.removeEventListener(TOKEN_SAVED_EVENT, load);
  }, [load]);

  const lookup = async (indicator: string) => {
    if (busy || !indicator.trim()) return;
    setBusy(indicator);
    setError(null);
    setReport(null);
    const reply = await lookupThreat(indicator);
    if (reply.report) {
      setReport(reply.report);
      await load();
    } else {
      setError(reply.error);
    }
    setBusy(null);
  };

  const missingKeys = sources.filter((s) => !s.configured);
  const stix = toStixBundle(observed || []);

  const exportStix = () => {
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(stix, null, 2)], { type: 'application/stix+json' })
    );
    const a = document.createElement('a');
    a.href = url;
    a.download = `cyberorbit-indicators-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="flex flex-col gap-5">
      <div className={CARD}>
        <h2 className="font-display text-lg font-extrabold text-[#253835] mb-1 flex items-center gap-2 m-0">
          <ShieldAlert className="w-5 h-5 text-[#d49b28]" />
          <span>Threat Intelligence Lookup</span>
        </h2>
        <p className="text-xs text-[#6c8582] mb-4 mt-1">
          Checks a public IP address or domain with outside sources. What you enter is sent to them. Private
          addresses are never sent.
        </p>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            lookup(query);
          }}
          className="flex flex-wrap gap-3"
        >
          <div className="flex-1 min-w-[220px] flex items-center gap-2 bg-[#f0f5f3] px-4 py-2.5 rounded-full border border-[#d4deda]">
            <Search className="w-4 h-4 text-[#6c8582]" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              aria-label="IP address or domain"
              placeholder="IP address or domain"
              className="w-full bg-transparent border-none outline-none text-xs text-[#253835] font-mono-code"
            />
          </div>
          <button
            type="submit"
            disabled={busy !== null || !query.trim()}
            className="bg-[#334d4a] hover:bg-[#253835] text-white px-6 py-2.5 rounded-full font-bold text-xs border-none cursor-pointer disabled:opacity-50"
          >
            {busy ? 'Checking…' : 'Look up'}
          </button>
        </form>

        {busy && (
          <p role="status" className="text-xs text-[#253835] mt-3 mb-0">
            Asking the sources. Heavily reported addresses can take up to 25 seconds.
          </p>
        )}
        {missingKeys.length > 0 && (
          <p className="text-xs text-[#253835] mt-3 mb-0">
            Not set up: {missingKeys.map((s) => `${s.name} (${s.keyName})`).join(', ')}. Add the key to .env.local and
            restart the server.
          </p>
        )}
        {cache && !cache.persisted && cache.error && (
          <p className="text-xs text-[#253835] mt-2 mb-0">
            {cache.error} {cache.hint}
          </p>
        )}
        {error && (
          <p role="alert" className="text-xs font-bold text-[#b33636] mt-3 mb-0">
            {error}
          </p>
        )}
      </div>

      {report && (
        <div className={CARD} aria-live="polite">
          <div className="flex flex-wrap items-center gap-3 mb-1">
            <h3 className="font-mono-code text-xl font-extrabold text-[#253835] m-0 break-all">{report.indicator}</h3>
            <Verdict verdict={report.verdict} />
          </div>
          <p className="text-xs text-[#253835] mt-1 mb-4">{report.reason}</p>
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 items-start">
            {report.providers.map((p) => (
              <SourceCard key={p.provider} result={p} />
            ))}
          </div>
          <details className="text-xs text-[#6c8582] mt-4">
            <summary className="cursor-pointer">How the label is chosen</summary>
            <p className="mb-0">
              The most serious answer wins, and scores are never combined. Malicious: AbuseIPDB confidence of 75% or
              more, or 3 or more VirusTotal vendors. Suspicious: AbuseIPDB 25% to 74%, 1 or 2 VirusTotal vendors, or an
              OTX community report. The VirusTotal cut-offs are CyberOrbit's own choice.
            </p>
          </details>
        </div>
      )}

      <div className={CARD}>
        <div className="flex flex-wrap justify-between items-center gap-3 mb-2">
          <h3 className="font-display text-base font-extrabold text-[#253835] flex items-center gap-2 m-0">
            <Database className="w-4 h-4 text-[#d49b28]" />
            <span>Seen on Your Network</span>
          </h3>
          <button
            onClick={exportStix}
            disabled={stix.objects.length === 0}
            title={stix.objects.length === 0 ? 'Nothing in this list has been flagged' : undefined}
            className="bg-[#dce3e0] hover:bg-[#c2ceca] text-[#253835] px-4 py-2 rounded-full font-bold text-xs border-none cursor-pointer flex items-center gap-1.5 disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export flagged (STIX 2.1)</span>
          </button>
        </div>
        <p className="text-xs text-[#6c8582] mt-0 mb-3">
          Public addresses and domains in stored Suricata records. Being listed here does not mean something is wrong.
          Nothing is sent out until you choose Check.
        </p>

        {observedError ? (
          <p role="alert" className="text-xs font-bold text-[#b33636] m-0">
            {observedError}
          </p>
        ) : observed === null ? (
          <p className="text-xs text-[#6c8582] m-0">Loading…</p>
        ) : observed.length === 0 ? (
          <p className="text-xs text-[#6c8582] m-0">No public addresses or domains have been recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#d4deda]">
                  <th className={TH}>Address or domain</th>
                  <th className={TH}>Alerts</th>
                  <th className={TH}>Connections</th>
                  <th className={TH}>Last seen</th>
                  <th className={TH}>Reputation</th>
                  <th className={TH}>
                    <span className="sr-only">Action</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {observed.map((item) => (
                  <tr key={item.indicator} className="border-b border-[#edf2f0]">
                    <td className="py-3 px-3 font-mono-code font-bold text-[#334d4a] break-all">{item.indicator}</td>
                    <td className="py-3 px-3">
                      {item.alertCount}
                      {item.maxSeverity ? ` (${item.maxSeverity})` : ''}
                    </td>
                    <td className="py-3 px-3">{item.eventCount}</td>
                    <td className="py-3 px-3 whitespace-nowrap">{new Date(item.lastSeen).toLocaleString()}</td>
                    <td className="py-3 px-3">
                      {item.report ? (
                        <Verdict verdict={item.report.verdict} />
                      ) : (
                        <span className="text-[#6c8582]">Not checked</span>
                      )}
                    </td>
                    <td className="py-3 px-3 text-right">
                      <button
                        onClick={() => {
                          setQuery(item.indicator);
                          lookup(item.indicator);
                        }}
                        disabled={busy !== null}
                        aria-label={`${item.report ? 'View' : 'Check'} ${item.indicator}`}
                        className="bg-[#334d4a] hover:bg-[#253835] text-white px-3 py-1 rounded-full text-[11px] font-bold border-none cursor-pointer disabled:opacity-50"
                      >
                        {busy === item.indicator ? 'Checking…' : item.report ? 'View' : 'Check'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
