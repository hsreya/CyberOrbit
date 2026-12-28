import React, { useEffect, useState } from 'react';
import { Activity } from 'lucide-react';
import { apiGet, hasAccessToken, TOKEN_SAVED_EVENT } from '../lib/api';
import type { SuricataWatcherStatus } from '../types';
import { formatBytes } from '../lib/format';

interface FlowRow {
  id: string;
  source_ip: string;
  source_port: number | null;
  dest_ip: string | null;
  dest_port: number;
  protocol: string;
  bytes: number;
  packets: number;
  status: string;
  recorded_at: string;
}

const HEADERS = ['Ended', 'Source', 'Destination', 'Protocol', 'Transferred', 'State'];

export const LiveFlowsPanel: React.FC<{ sensor: SuricataWatcherStatus | null }> = ({ sensor }) => {
  const [flows, setFlows] = useState<FlowRow[]>([]);
  const [message, setMessage] = useState('Loading connections…');

  useEffect(() => {
    let active = true;
    const lock = () => {
      setFlows([]);
      setMessage('Enter the access token to see connections.');
    };
    const load = async () => {
      if (!hasAccessToken()) return lock();
      try {
        const res = await apiGet('/api/flows?limit=50');
        const data = await res.json();
        if (!active) return;
        if (res.status === 401) return lock();
        if (res.ok) setFlows(data.flows);
        setMessage(res.ok ? 'No connections have been recorded yet.' : data.persistence?.error || data.error);
      } catch {
        if (active) setMessage('The CyberOrbit server could not be reached.');
      }
    };
    void load();
    const timer = setInterval(() => void load(), 5000);
    window.addEventListener(TOKEN_SAVED_EVENT, load);
    return () => {
      active = false;
      window.removeEventListener(TOKEN_SAVED_EVENT, load);
      clearInterval(timer);
    };
  }, []);

  const stats = sensor?.latestStats;
  const cards: Array<[string, string]> = [
    ['Active flows', stats?.activeFlows?.toLocaleString() ?? '—'],
    ['Packets captured', stats?.kernelPackets?.toLocaleString() ?? '—'],
    ['Packets dropped', stats?.kernelDrops?.toLocaleString() ?? '—'],
    ['Rules loaded', stats?.rulesLoaded?.toLocaleString() ?? '—'],
  ];

  return (
    <div className="flex flex-col gap-5">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {cards.map(([label, value]) => (
          <div key={label} className="bg-white rounded-2xl p-4 border border-[#d4deda] shadow-sm">
            <span className="text-[10px] font-bold text-[#6c8582] uppercase block">{label}</span>
            <span className="text-xl font-black text-[#253835]">{value}</span>
          </div>
        ))}
      </div>

      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm">
        <h2 className="font-display text-base font-extrabold text-[#253835] flex items-center gap-2 m-0">
          <Activity className="w-4 h-4 text-[#d49b28]" />
          <span>Recorded Connections</span>
        </h2>
        <p className="text-xs text-[#6c8582] mt-1 mb-4">
          The 50 most recent flows from Suricata. A flow appears after its connection ends or times out.
        </p>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#d4deda]">
                {HEADERS.map((h) => (
                  <th key={h} className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {flows.map((f) => (
                <tr key={f.id} className="border-b border-[#edf2f0] hover:bg-[#f0f5f3] font-mono-code">
                  <td className="py-3 px-3 text-[#6c8582]">{new Date(f.recorded_at).toLocaleTimeString()}</td>
                  <td className="py-3 px-3 font-bold text-[#334d4a]">
                    {f.source_ip}
                    {f.source_port ? ` : ${f.source_port}` : ''}
                  </td>
                  <td className="py-3 px-3 text-[#334d4a]">
                    {f.dest_ip}
                    {f.dest_port ? ` : ${f.dest_port}` : ''}
                  </td>
                  <td className="py-3 px-3">{f.protocol}</td>
                  <td className="py-3 px-3">
                    {formatBytes(f.bytes)} ({f.packets} pkts)
                  </td>
                  <td className="py-3 px-3">{f.status}</td>
                </tr>
              ))}
              {flows.length === 0 && (
                <tr>
                  <td colSpan={HEADERS.length} className="py-6 text-center text-[#6c8582]">
                    {message}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
