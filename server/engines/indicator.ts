import { BlockList, isIP } from 'node:net';
import { domainToASCII } from 'node:url';
import type { IndicatorType } from '../types.ts';

export type ParsedIndicator =
  | { ok: true; indicator: string; type: IndicatorType }
  | { ok: false; code: 'INVALID_INDICATOR' | 'NOT_PUBLIC'; error: string };

// Ranges that are private, reserved or used for documentation (IANA special-purpose registry).
const reserved = new BlockList();
for (const [net, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
] as const) {
  reserved.addSubnet(net, prefix, 'ipv4');
}
reserved.addSubnet('2001:db8::', 32, 'ipv6');

const globalIpv6 = new BlockList();
globalIpv6.addSubnet('2000::', 3, 'ipv6');

const INTERNAL_SUFFIXES = new Set([
  'local', 'localhost', 'localdomain', 'internal', 'intranet', 'lan', 'home', 'corp', 'private',
  'test', 'example', 'invalid', 'arpa', 'onion',
]);

/** Accepts one public IP address or domain. Internal names and addresses must never leave the network. */
export function parseIndicator(input: unknown): ParsedIndicator {
  const invalid = {
    ok: false,
    code: 'INVALID_INDICATOR',
    error: 'Enter one IP address or domain name, such as 8.8.8.8 or example.com.',
  } as const;
  if (typeof input !== 'string' || input.length > 260) return invalid;
  // Analysts often write 1.2.3[.]4 so that a dangerous address is not clickable.
  const text = input.trim().replace(/\[\.\]/g, '.').replace(/\.$/, '').toLowerCase();

  const version = isIP(text);
  if (version) {
    const isPublic =
      version === 4
        ? !reserved.check(text, 'ipv4')
        : !text.includes('%') && globalIpv6.check(text, 'ipv6') && !reserved.check(text, 'ipv6');
    if (!isPublic) {
      return {
        ok: false,
        code: 'NOT_PUBLIC',
        error: `${text} is a private or reserved address. Outside sources know nothing about it, so it was not sent.`,
      };
    }
    // One spelling per IPv6 address, so it is cached once.
    const indicator = version === 6 ? new URL(`http://[${text}]/`).hostname.slice(1, -1) : text;
    return { ok: true, indicator, type: 'ip' };
  }

  // domainToASCII quietly drops everything after characters like "/", so refuse those first.
  if (/[\s/\\?#@:%]/.test(text)) return invalid;
  const domain = domainToASCII(text);
  const labels = domain.split('.');
  const suffix = labels[labels.length - 1];
  const wellFormed =
    domain.length <= 253 &&
    labels.every((l) => /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/.test(l)) &&
    /^([a-z]{2,63}|xn--[a-z0-9-]+)$/.test(suffix);
  if (!domain || !wellFormed) return invalid;
  if (labels.length < 2 || INTERNAL_SUFFIXES.has(suffix)) {
    return {
      ok: false,
      code: 'NOT_PUBLIC',
      error: `${domain} is an internal or reserved name, so it was not sent to outside sources.`,
    };
  }
  return { ok: true, indicator: domain, type: 'domain' };
}
