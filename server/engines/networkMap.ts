import net from 'node:net';
import os from 'node:os';
import { getSupabaseClients } from '../db/supabaseAdmin.ts';
import { LIVE_SOURCES, type MapAlert, type MapDevice, type MapGroup, type MapLink, type MapServer, type NetworkMap } from '../types.ts';
import { isPrivateIp, isPublicIp } from './mitre.ts';

/** Who talked to whom, built from stored Suricata records only. Reads, never writes. */

const PAGE = 1000; // Supabase returns at most 1000 rows per request
const MAX_PAGES = 20;
const HOUR = 3_600_000;
const HOURS = [1, 24, 168];
const NAME_DAYS = 7;
const MAX_GROUPS = 7;
const MAX_ALERTS = 100;
const OPEN = ['UNREVIEWED', 'CONFIRMED'];
/** Hosts that serve system updates. Anything else is grouped by its domain. */
const UPDATE_HOST = /(^|\.)((archive|security|ports)\.ubuntu\.com|(deb|security)\.debian\.org|(windowsupdate|update\.microsoft)\.com)$/;

type Row = Record<string, any>;
type Query = PromiseLike<{ data: Row[] | null; error: { message: string } | null }>;

async function readAll(page: (from: number, to: number) => Query, maxPages = MAX_PAGES) {
  const rows: Row[] = [];
  for (let i = 0; i < maxPages; i += 1) {
    const { data, error } = await page(i * PAGE, (i + 1) * PAGE - 1);
    if (error) throw new Error(error.message);
    rows.push(...(data ?? []));
    if ((data ?? []).length < PAGE) return { rows, truncated: false };
  }
  return { rows, truncated: true };
}

/** Sent to everyone nearby (multicast or broadcast), so it is not a connection between two computers. */
export function isAnnouncement(ip: string): boolean {
  return /^(ff|2(2[4-9]|3\d)\.)/i.test(ip) || (net.isIPv4(ip) && ip.endsWith('.255'));
}

const isLocal = (ip: string) => isPrivateIp(ip) || /^(fe[89ab]|169\.254\.)/i.test(ip);

/** A name seen in traffic is written by whoever sent it, so only plain host names are accepted. */
function hostName(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > 253) return null;
  const name = value.toLowerCase().replace(/\.$/, '');
  return /^([a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{1,62}$/.test(name) ? name : null;
}

function domainOf(name: string): string {
  const parts = name.split('.');
  const last = parts.length > 2 && parts.at(-1)!.length === 2 && parts.at(-2)!.length <= 3 ? 3 : 2; // example.co.uk
  return parts.slice(-last).join('.');
}

function groupFor(names: string[], onlyClock: boolean): Pick<MapGroup, 'id' | 'label'> {
  if (names.some((n) => UPDATE_HOST.test(n))) return { id: 'updates', label: 'System updates' };
  if (names.length > 0) {
    const domain = domainOf(names[0]);
    return { id: `domain:${domain}`, label: domain };
  }
  return onlyClock ? { id: 'clock', label: 'Clock servers' } : { id: 'unknown', label: 'Name unknown' };
}

const toNumber = (ip: string) => ip.split('.').reduce((n, part) => n * 256 + Number(part), 0);

/** Suricata writes IPv6 addresses in full, the operating system shortens them. */
const shorten = (ip: string) => (net.isIPv6(ip) ? new URL(`http://[${ip.split('%')[0]}]`).hostname.slice(1, -1) : ip);

/** Names our own machines from this computer's network settings. Everything else keeps its address. */
export function labelDevices(addresses: string[], interfaces = os.networkInterfaces(), distro = process.env.SURICATA_WSL_DISTRO): Map<string, string> {
  const labels = new Map<string, string>();
  const entries = Object.entries(interfaces).flatMap(([name, list]) => (list ?? []).map((i) => ({ ...i, name })));
  const system = process.platform === 'win32' ? 'Windows' : os.type();
  for (const ip of addresses) {
    if (entries.some((i) => shorten(i.address) === shorten(ip))) {
      labels.set(ip, `This computer (${system})`);
    } else if (net.isIPv4(ip)) {
      const wsl = entries.find((i) => i.family === 'IPv4' && /WSL/i.test(i.name));
      if (!wsl) continue;
      const size = 2 ** (32 - Number(wsl.cidr?.split('/')[1] ?? 32));
      if (Math.floor(toNumber(ip) / size) === Math.floor(toNumber(wsl.address) / size)) labels.set(ip, `${distro || 'Linux'} (WSL)`);
    }
  }
  return labels;
}

export async function getNetworkMap(hoursInput: unknown): Promise<NetworkMap> {
  const hours = HOURS.includes(Number(hoursInput)) ? Number(hoursInput) : 24;
  const now = Date.now();
  const since = new Date(now - hours * HOUR).toISOString();
  const { readClient } = getSupabaseClients();
  if (!readClient) throw new Error('The database is not configured.');

  const [flows, named, alertEvents, anomalies] = await Promise.all([
    readAll((a, b) =>
      readClient.from('network_flows')
        .select('source_ip,source_port,dest_ip,dest_port,protocol,bytes,recorded_at')
        .eq('source_type', 'suricata_eve').gte('recorded_at', since)
        .order('recorded_at', { ascending: false }).range(a, b)),
    readAll((a, b) =>
      readClient.from('suricata_events')
        .select('event_type,dest_ip,raw_eve,event_timestamp')
        .eq('origin_type', 'suricata_eve').in('event_type', ['tls', 'http'])
        .gte('event_timestamp', new Date(now - NAME_DAYS * 24 * HOUR).toISOString())
        .order('event_timestamp', { ascending: false }).range(a, b), 3),
    readAll((a, b) =>
      readClient.from('suricata_events')
        .select('id,src_ip,dest_ip,event_timestamp')
        .eq('origin_type', 'suricata_eve').eq('event_type', 'alert').gte('event_timestamp', since)
        .order('event_timestamp', { ascending: false }).range(a, b), 5),
    readAll((a, b) =>
      readClient.from('anomalies')
        .select('id,event,ip,asset,severity,status,observed_at')
        .in('source_type', LIVE_SOURCES).gte('observed_at', since)
        .order('observed_at', { ascending: false }).range(a, b), 5),
  ]);

  const names = new Map<string, Set<string>>();
  for (const e of named.rows) {
    const name = hostName(e.event_type === 'tls' ? e.raw_eve?.tls?.sni : e.raw_eve?.http?.hostname);
    if (!name || !isPublicIp(e.dest_ip)) continue;
    if (!names.has(e.dest_ip)) names.set(e.dest_ip, new Set());
    names.get(e.dest_ip)!.add(name);
  }

  const devices = new Map<string, MapDevice>();
  const servers = new Map<string, MapServer & { clock: boolean }>();
  const pairs = new Map<string, { a: string; b: string; connections: number; bytes: number; open: number; closed: number }>();
  const senders = new Map<string, number>();

  /** Registers both ends. Returns null for what does not belong on the map. */
  const pairOf = (src: string, dest: string) => {
    if (!isLocal(src) && !isLocal(dest)) return null;
    if (src === dest) return null;
    for (const ip of [src, dest]) {
      if (isLocal(ip)) {
        if (!devices.has(ip)) devices.set(ip, { address: ip, label: null, connections: 0, bytes: 0, openAlerts: 0, closedAlerts: 0 });
      } else if (!servers.has(ip)) {
        servers.set(ip, { address: ip, names: [...(names.get(ip) ?? [])].sort(), ports: [], connections: 0, incoming: 0, bytes: 0, openAlerts: 0, closedAlerts: 0, clock: true });
      }
    }
    // Our own device first, so that both directions land on the same line.
    const [a, b] = isLocal(src) && (!isLocal(dest) || src < dest) ? [src, dest] : [dest, src];
    const key = `${a}|${b}`;
    if (!pairs.has(key)) pairs.set(key, { a, b, connections: 0, bytes: 0, open: 0, closed: 0 });
    return pairs.get(key)!;
  };

  for (const f of flows.rows) {
    if (!f.source_ip || !f.dest_ip) continue;
    if (isAnnouncement(f.dest_ip)) {
      senders.set(f.source_ip, (senders.get(f.source_ip) ?? 0) + 1);
      continue;
    }
    const pair = pairOf(f.source_ip, f.dest_ip);
    if (!pair) continue;
    const bytes = Number(f.bytes) || 0;
    pair.connections += 1;
    pair.bytes += bytes;
    for (const ip of [f.source_ip, f.dest_ip]) {
      const node = devices.get(ip) ?? servers.get(ip)!;
      node.connections += 1;
      node.bytes += bytes;
    }
    const server = servers.get(f.source_ip) ?? servers.get(f.dest_ip);
    if (server) {
      const incoming = server.address === f.source_ip;
      const port = Number(incoming ? f.source_port : f.dest_port) || 0;
      if (incoming) server.incoming += 1;
      if (port !== 123) server.clock = false;
      if (port && !server.ports.includes(port)) server.ports.push(port);
    }
  }

  // Alerts from Suricata name both ends in their record. Our own detectors name them in the alert itself.
  const ends = new Map(alertEvents.rows.map((e) => [e.id, e]));
  const alerts: MapAlert[] = [];
  for (const row of anomalies.rows) {
    const from = ends.get(row.id)?.src_ip ?? row.ip;
    const to = ends.get(row.id)?.dest_ip ?? row.asset;
    if (!net.isIP(from ?? '') || !net.isIP(to ?? '') || isAnnouncement(to)) continue;
    const pair = pairOf(from, to);
    if (!pair) continue;
    const open = OPEN.includes(row.status);
    pair[open ? 'open' : 'closed'] += 1;
    for (const ip of [from, to]) {
      const node = devices.get(ip) ?? servers.get(ip)!;
      node[open ? 'openAlerts' : 'closedAlerts'] += 1;
    }
    alerts.push({ id: row.id, event: row.event, severity: row.severity, status: row.status, from, to, at: row.observed_at });
  }

  const labels = labelDevices([...devices.keys(), ...senders.keys()]);
  for (const d of devices.values()) d.label = labels.get(d.address) ?? null;

  const busiest = (x: { openAlerts: number; connections: number }, y: { openAlerts: number; connections: number }) =>
    y.openAlerts - x.openAlerts || y.connections - x.connections;

  const groups = new Map<string, MapGroup>();
  for (const { clock, ...server } of [...servers.values()].sort(busiest)) {
    const { id, label } = groupFor(server.names, clock && server.connections > 0);
    if (!groups.has(id)) groups.set(id, { id, label, servers: [], connections: 0, bytes: 0, openAlerts: 0, closedAlerts: 0 });
    addServer(groups.get(id)!, server);
  }
  let list = [...groups.values()].sort(busiest);
  if (list.length > MAX_GROUPS) {
    const other: MapGroup = { id: 'other', label: 'Other names', servers: [], connections: 0, bytes: 0, openAlerts: 0, closedAlerts: 0 };
    list.slice(MAX_GROUPS - 1).forEach((g) => g.servers.forEach((s) => addServer(other, s)));
    list = [...list.slice(0, MAX_GROUPS - 1), other];
  }

  const groupOf = new Map(list.flatMap((g) => g.servers.map((s) => [s.address, g.id] as const)));
  const links = new Map<string, MapLink>();
  for (const p of pairs.values()) {
    const to = groupOf.get(p.b) ?? p.b;
    const key = `${p.a}|${to}`;
    const link = links.get(key) ?? { from: p.a, to, connections: 0, bytes: 0, openAlerts: 0, closedAlerts: 0 };
    link.connections += p.connections;
    link.bytes += p.bytes;
    link.openAlerts += p.open;
    link.closedAlerts += p.closed;
    links.set(key, link);
  }

  return {
    hours,
    from: since,
    to: new Date(now).toISOString(),
    truncated: flows.truncated || alertEvents.truncated || anomalies.truncated,
    devices: [...devices.values()].sort(busiest),
    groups: list,
    links: [...links.values()],
    // Open ones first, so that the limit never hides them behind closed ones.
    alerts: [...alerts.filter((a) => OPEN.includes(a.status)), ...alerts.filter((a) => !OPEN.includes(a.status))].slice(0, MAX_ALERTS),
    announcements: [...senders].map(([address, connections]) => ({ address, label: labels.get(address) ?? null, connections }))
      .sort((x, y) => y.connections - x.connections),
  };
}

function addServer(group: MapGroup, server: MapServer) {
  group.servers.push(server);
  group.connections += server.connections;
  group.bytes += server.bytes;
  group.openAlerts += server.openAlerts;
  group.closedAlerts += server.closedAlerts;
}
