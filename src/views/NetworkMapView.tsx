import React, { useCallback, useEffect, useRef, useState } from 'react';
import { apiGet, hasAccessToken, TOKEN_SAVED_EVENT } from '../lib/api';
import { formatBytes } from '../lib/format';
import type { MapAlert, MapDevice, MapGroup, NetworkMap } from '../types';
import { STATUS_LABEL } from '../components/AlertFeedback';

const TIMES = [
  { hours: 1, label: 'Last hour' },
  { hours: 24, label: 'Last day' },
  { hours: 168, label: 'Last 7 days' },
];
const MAX_DRAWN = 8;
const CARD = 'bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm text-xs text-[#253835]';
const RED = '#d94b4b';
const GREY = '#9cb1ae';

// Size of the drawing, in its own units.
const WIDTH = 760;
const LEFT = { x: 80, width: 240 };
const RIGHT = { x: 500, width: 240 };
const BOX = 54;
const STEP = 80;

const count = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
const cut = (text: string, max: number) => (text.length > max ? `${text.slice(0, max - 1)}…` : text);
const deviceName = (d: { address: string; label: string | null }) => d.label ?? d.address;

const PORTS: Record<number, string> = {
  22: 'SSH', 25: 'mail', 53: 'DNS', 80: 'web', 123: 'clock', 443: 'secure web', 445: 'file sharing', 3389: 'remote desktop',
};
const portName = (p: number) => (PORTS[p] ? `${p} (${PORTS[p]})` : String(p));

interface NodeProps {
  x: number;
  y: number;
  width: number;
  title: string;
  subtitle: string;
  openAlerts: number;
  selected: boolean;
  faded: boolean;
  onSelect: () => void;
}

const Node: React.FC<NodeProps> = ({ x, y, width, title, subtitle, openAlerts, selected, faded, onSelect }) => (
  <g
    role="button"
    tabIndex={0}
    aria-pressed={selected}
    aria-label={`${title}, ${subtitle}${openAlerts ? `, ${count(openAlerts, 'open alert')}` : ''}`}
    className="cursor-pointer"
    opacity={faded ? 0.3 : 1}
    onClick={onSelect}
    onKeyDown={(e) => {
      if (e.key !== 'Enter' && e.key !== ' ') return;
      e.preventDefault();
      onSelect();
    }}
  >
    <rect
      x={x} y={y} width={width} height={BOX} rx={12}
      fill={openAlerts ? '#fdeeee' : '#f6f9f8'}
      stroke={openAlerts ? RED : selected ? '#334d4a' : '#c3d0cc'}
      strokeWidth={selected ? 2.5 : 1}
    />
    <text x={x + 14} y={y + 22} fontSize={13} fontWeight={700} fill="#253835">{cut(title, 28)}</text>
    <text x={x + 14} y={y + 40} fontSize={11} fill={openAlerts ? '#a32d2d' : '#5a716e'}>
      {openAlerts ? `${count(openAlerts, 'open alert')}, ` : ''}{subtitle}
    </text>
  </g>
);

const Drawing: React.FC<{ map: NetworkMap; selected: string | null; onSelect: (id: string) => void }> = ({ map, selected, onSelect }) => {
  const devices = map.devices.slice(0, MAX_DRAWN);
  const rows = Math.max(devices.length, map.groups.length, 1);
  const height = 34 + rows * STEP;
  const top = (n: number, i: number) => 40 + ((rows - n) * STEP) / 2 + i * STEP;
  const deviceY = new Map<string, number>(devices.map((d, i) => [d.address, top(devices.length, i)]));
  const groupY = new Map<string, number>(map.groups.map((g, i) => [g.id, top(map.groups.length, i)]));
  const links = map.links.filter((l) => deviceY.has(l.from) && (deviceY.has(l.to) || groupY.has(l.to)));
  const most = Math.max(1, ...links.map((l) => l.connections));
  const near = new Set(links.flatMap((l) => (l.from === selected || l.to === selected ? [l.from, l.to] : [])));
  const drawnSelection = selected !== null && (deviceY.has(selected) || groupY.has(selected));
  const faded = (id: string) => drawnSelection && id !== selected && !near.has(id);

  return (
    <div className="overflow-x-auto">
      <svg viewBox={`0 0 ${WIDTH} ${height}`} className="w-full min-w-[560px] block" role="group" aria-label="Network map">
        <text x={LEFT.x} y={20} fontSize={12} fontWeight={700} fill="#5a716e">Your network</text>
        <text x={RIGHT.x} y={20} fontSize={12} fontWeight={700} fill="#5a716e">Outside servers</text>
        {links.map((l) => {
          const y1 = deviceY.get(l.from)! + BOX / 2;
          const inside = deviceY.get(l.to);
          const y2 = (inside ?? groupY.get(l.to)!) + BOX / 2;
          const bend = Math.min(70, 26 + Math.abs(y2 - y1) / 8);
          const path = inside !== undefined
            ? `M ${LEFT.x} ${y1} C ${LEFT.x - bend} ${y1}, ${LEFT.x - bend} ${y2}, ${LEFT.x} ${y2}`
            : `M ${LEFT.x + LEFT.width} ${y1} C 410 ${y1}, 410 ${y2}, ${RIGHT.x} ${y2}`;
          return (
            <path
              key={`${l.from}|${l.to}`}
              d={path}
              fill="none"
              stroke={l.openAlerts ? RED : GREY}
              strokeWidth={1.5 + 5 * Math.sqrt(l.connections / most)}
              strokeDasharray={l.openAlerts ? '7 4' : undefined}
              opacity={drawnSelection && l.from !== selected && l.to !== selected ? 0.15 : 0.9}
            >
              <title>
                {`${count(l.connections, 'connection')}, ${formatBytes(l.bytes)}${l.openAlerts ? `, ${count(l.openAlerts, 'open alert')}` : ''}`}
              </title>
            </path>
          );
        })}
        {devices.map((d) => (
          <Node
            key={d.address} {...LEFT} y={deviceY.get(d.address)!}
            title={deviceName(d)}
            subtitle={d.label ? d.address : count(d.connections, 'connection')}
            openAlerts={d.openAlerts} selected={selected === d.address} faded={faded(d.address)}
            onSelect={() => onSelect(d.address)}
          />
        ))}
        {map.groups.map((g) => (
          <Node
            key={g.id} {...RIGHT} y={groupY.get(g.id)!}
            title={g.label}
            subtitle={`${count(g.servers.length, 'server')}, ${count(g.connections, 'connection')}`}
            openAlerts={g.openAlerts} selected={selected === g.id} faded={faded(g.id)}
            onSelect={() => onSelect(g.id)}
          />
        ))}
      </svg>
    </div>
  );
};

const TH = 'text-left font-bold text-[#5a716e] py-2 pr-3 whitespace-nowrap';
const TD = 'py-2 pr-3 align-top border-t border-[#e6ecea] whitespace-nowrap';

/** The same alert between the same two computers is one entry with a count. Newest first within each kind. */
const Alerts: React.FC<{ alerts: MapAlert[]; name: (ip: string) => string }> = ({ alerts, name }) => {
  const kinds = new Map<string, { alert: MapAlert; times: number }>();
  for (const a of alerts) {
    const key = [a.event, a.status, a.severity, a.from, a.to].join('|');
    const kind = kinds.get(key);
    if (kind) kind.times += 1;
    else kinds.set(key, { alert: a, times: 1 });
  }
  const list = [...kinds.values()];
  if (list.length === 0) return null;
  return (
    <>
      <h3 className="text-xs font-bold mt-5 mb-1">Alerts</h3>
      <ul className="pl-4 m-0 list-disc flex flex-col gap-1.5">
        {list.slice(0, 10).map(({ alert: a, times }) => (
          <li key={a.id}>
            <b>{a.event}</b>{times > 1 && ` (${times} times)`}
            <br />
            {STATUS_LABEL[a.status as keyof typeof STATUS_LABEL] ?? a.status}, {a.severity.toLowerCase()}, {name(a.from)} to {name(a.to)},{' '}
            {times > 1 && 'latest '}{new Date(a.at).toLocaleString()}
          </li>
        ))}
      </ul>
      {list.length > 10 && <p className="mt-2 mb-0">And {list.length - 10} more kinds. See the Alerts Console.</p>}
    </>
  );
};

const Details: React.FC<{ map: NetworkMap; device?: MapDevice; group?: MapGroup; onClose: () => void }> = ({ map, device, group, onClose }) => {
  const node = (device ?? group)!;
  const mine = new Set(device ? [device.address] : group!.servers.map((s) => s.address));
  const alerts = map.alerts.filter((a) => mine.has(a.from) || mine.has(a.to));
  const name = (ip: string) => map.devices.find((d) => d.address === ip)?.label ?? ip;
  const links = device ? map.links.filter((l) => l.from === device.address || l.to === device.address) : [];
  return (
    <section className={CARD} aria-live="polite">
      <div className="flex justify-between items-start gap-4">
        <div>
          <h2 className="font-display text-base font-extrabold m-0">{device ? deviceName(device) : group!.label}</h2>
          <p className="text-[#5a716e] mt-1 mb-3">
            {device?.label ? `${device.address}, ` : ''}
            {count(node.connections, 'connection')}, {formatBytes(node.bytes)}, {count(node.openAlerts, 'open alert')},{' '}
            {count(node.closedAlerts, 'closed alert')}
          </p>
        </div>
        <button type="button" onClick={onClose} className="bg-[#dce3e0] hover:bg-[#cdd7d3] font-bold px-3 py-1.5 rounded-full border-none cursor-pointer">
          Close
        </button>
      </div>
      {group?.id === 'unknown' && (
        <p className="mt-0 mb-3">Suricata recorded no name for these servers. That alone does not make them dangerous. You can check an address under Threat Intel.</p>
      )}
      <div className="overflow-x-auto">
        {device ? (
          <table className="w-full border-collapse">
            <thead><tr>{['Connected to', 'Connections', 'Data', 'Open alerts'].map((h) => <th key={h} className={TH}>{h}</th>)}</tr></thead>
            <tbody>
              {[...links].sort((a, b) => b.connections - a.connections).map((l) => {
                const other = l.from === device.address ? l.to : l.from;
                return (
                  <tr key={other}>
                    <td className={TD}>{map.groups.find((g) => g.id === other)?.label ?? name(other)}</td>
                    <td className={TD}>{l.connections.toLocaleString()}</td>
                    <td className={TD}>{formatBytes(l.bytes)}</td>
                    <td className={TD}>{l.openAlerts}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        ) : (
          <table className="w-full border-collapse">
            <thead><tr>{['Server', 'Name seen in traffic', 'Port', 'Connections', 'Incoming', 'Data', 'Open alerts'].map((h) => <th key={h} className={TH}>{h}</th>)}</tr></thead>
            <tbody>
              {group!.servers.slice(0, 50).map((s) => (
                <tr key={s.address}>
                  <td className={`${TD} font-mono`}>{s.address}</td>
                  <td className={TD}>
                    {s.names.length === 0 && '–'}
                    {s.names.slice(0, 3).map((n) => <div key={n} title={n}>{cut(n, 40)}</div>)}
                    {s.names.length > 3 && `+${s.names.length - 3}`}
                  </td>
                  <td className={TD}>{s.ports.slice(0, 4).map(portName).join(', ') || '–'}{s.ports.length > 4 ? ` +${s.ports.length - 4}` : ''}</td>
                  <td className={TD}>{s.connections.toLocaleString()}</td>
                  <td className={TD}>{s.incoming}</td>
                  <td className={TD}>{formatBytes(s.bytes)}</td>
                  <td className={TD}>{s.openAlerts}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      {group && group.servers.length > 50 && <p className="mb-0">Only the first 50 of {group.servers.length} servers are listed.</p>}
      <Alerts alerts={alerts} name={name} />
    </section>
  );
};

/** Who talks to whom, from stored Suricata records. Never shows simulated traffic. */
export const NetworkMapView: React.FC<{ isDemo: boolean }> = ({ isDemo }) => {
  const [hours, setHours] = useState(24);
  const [map, setMap] = useState<NetworkMap | null>(null);
  const [message, setMessage] = useState<string | null>('Loading the map…');
  const [selected, setSelected] = useState<string | null>(null);
  const [showAnnouncements, setShowAnnouncements] = useState(false);
  const latest = useRef(0);

  const load = useCallback(async () => {
    const request = ++latest.current;
    const show = (next: NetworkMap | null, text: string | null) => {
      if (request !== latest.current) return; // a newer request is on its way
      setMap(next);
      setMessage(text);
    };
    if (!hasAccessToken()) return show(null, 'Enter the access token to see the map.');
    try {
      const res = await apiGet(`/api/network-map?hours=${hours}`);
      const body = await res.json().catch(() => null);
      if (res.ok && body) show(body, null);
      else show(null, res.status === 401 ? 'Enter the access token to see the map.' : body?.error || 'The map could not be loaded.');
    } catch {
      show(null, 'The CyberOrbit server could not be reached.');
    }
  }, [hours]);

  useEffect(() => {
    if (isDemo) return;
    void load();
    const timer = setInterval(load, 30_000);
    window.addEventListener(TOKEN_SAVED_EVENT, load);
    return () => {
      latest.current += 1;
      clearInterval(timer);
      window.removeEventListener(TOKEN_SAVED_EVENT, load);
    };
  }, [isDemo, load]);

  if (isDemo) {
    return <section className={CARD}>The network map is built from real connections only. Switch to live data in the header to see it.</section>;
  }

  const device = map?.devices.find((d) => d.address === selected);
  const group = map?.groups.find((g) => g.id === selected);
  const announcements = map?.announcements.reduce((n, a) => n + a.connections, 0) ?? 0;
  const undrawn = map?.devices.slice(MAX_DRAWN) ?? [];
  const toggle = (id: string) => setSelected((now) => (now === id ? null : id));

  return (
    <div className="flex flex-col gap-5">
      <section className={CARD}>
        <div className="flex flex-wrap justify-between items-start gap-4 mb-4">
          <div>
            <h2 className="font-display text-base font-extrabold m-0">Who talks to whom?</h2>
            <p className="text-[#5a716e] mt-1 mb-0">Click a box for details. Only traffic the sensor saw is shown.</p>
          </div>
          <div className="flex gap-1.5" role="group" aria-label="Time">
            {TIMES.map((t) => (
              <button
                key={t.hours}
                type="button"
                aria-pressed={hours === t.hours}
                onClick={() => setHours(t.hours)}
                className={`font-bold px-3 py-1.5 rounded-full border-none cursor-pointer ${
                  hours === t.hours ? 'bg-[#334d4a] text-white' : 'bg-[#eef3f1] text-[#5a716e] hover:bg-[#dce3e0]'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>
        </div>

        {message && <p role="status" className="font-bold m-0">{message}</p>}
        {map && map.devices.length === 0 && <p className="m-0">No connections were recorded in this time.</p>}
        {map && map.devices.length > 0 && <Drawing map={map} selected={selected} onSelect={toggle} />}
        {map && (
          <>
            {undrawn.length > 0 && (
              <div className="mt-3">
                <b>{count(undrawn.length, 'more device')}:</b>
                <div className="flex flex-wrap gap-1.5 mt-1.5">
                  {undrawn.slice(0, 60).map((d) => (
                    <button key={d.address} type="button" aria-pressed={selected === d.address} onClick={() => toggle(d.address)}
                      className="bg-[#eef3f1] hover:bg-[#dce3e0] px-2.5 py-1 rounded-full border-none cursor-pointer">
                      {deviceName(d)}
                    </button>
                  ))}
                  {undrawn.length > 60 && <span className="py-1">and {undrawn.length - 60} more</span>}
                </div>
              </div>
            )}
            {map.devices.length > 0 && (
              <p className="flex flex-wrap items-center gap-x-5 gap-y-1 mt-3 mb-0 text-[#5a716e]">
                <span className="inline-flex items-center gap-1.5">
                  <svg width="26" height="8" aria-hidden="true"><line x1="0" y1="4" x2="26" y2="4" stroke={RED} strokeWidth="3" strokeDasharray="7 4" /></svg>
                  Alerts not reviewed, or real
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <svg width="26" height="8" aria-hidden="true"><line x1="0" y1="4" x2="26" y2="4" stroke={GREY} strokeWidth="5" /></svg>
                  Thicker: more connections
                </span>
              </p>
            )}
            {map.truncated && <p className="font-bold mt-3 mb-0">There are more records than the map can read. The oldest ones in this time are missing.</p>}
            {announcements > 0 && (
              <>
                <label className="inline-flex items-center gap-2 mt-4 cursor-pointer">
                  <input type="checkbox" checked={showAnnouncements} onChange={(e) => setShowAnnouncements(e.target.checked)} />
                  Show {count(announcements, 'local announcement')} (messages to everyone nearby, not drawn on the map)
                </label>
                {showAnnouncements && (
                  <div className="overflow-x-auto mt-2">
                    <table className="border-collapse">
                      <thead><tr><th className={TH}>Sender</th><th className={TH}>Announcements</th></tr></thead>
                      <tbody>
                        {map.announcements.slice(0, 50).map((a) => (
                          <tr key={a.address}>
                            <td className={TD}>{a.label ? `${a.label}, ` : ''}<span className="font-mono">{a.address}</span></td>
                            <td className={TD}>{a.connections.toLocaleString()}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            )}
          </>
        )}
      </section>
      {map && (device || group) && <Details map={map} device={device} group={group} onClose={() => setSelected(null)} />}
    </div>
  );
};
