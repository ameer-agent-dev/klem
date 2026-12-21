import { lookup } from 'node:dns/promises';
import net from 'node:net';

export class SsrfBlockedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SsrfBlockedError';
  }
}

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

function isRestrictedIpv4(octets: [number, number, number, number]): boolean {
  const [a, b] = octets;
  if (a === 0) return true; // 0.0.0.0/8 unspecified
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  return false;
}

function expandIpv6Groups(raw: string): number[] | null {
  let addr = raw.toLowerCase();
  const zoneIdx = addr.indexOf('%');
  if (zoneIdx !== -1) addr = addr.slice(0, zoneIdx);

  // Convert trailing dotted-quad IPv4 to two 16-bit hex groups
  const lastColon = addr.lastIndexOf(':');
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes('.')) {
    const v4 = parseIpv4Octets(addr.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const sides = addr.split('::');
  if (sides.length > 2) return null;

  const left = sides[0] ? sides[0].split(':').filter(Boolean) : [];
  const right = sides.length === 2 && sides[1] ? sides[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (sides.length === 1 && missing !== 0) return null;
  if (sides.length === 2 && missing < 0) return null;

  const full = [...left, ...Array<string>(missing).fill('0'), ...right];
  if (full.length !== 8) return null;

  const groups: number[] = [];
  for (const g of full) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    groups.push(parseInt(g, 16));
  }
  return groups;
}

export function isPrivateOrRestrictedIp(rawIp: string): boolean {
  const ip = rawIp.trim().replace(/^\[/, '').replace(/\]$/, '');
  const version = net.isIP(ip);
  if (version === 4) {
    const octets = parseIpv4Octets(ip);
    return octets ? isRestrictedIpv4(octets) : true;
  }
  if (version === 6) {
    const groups = expandIpv6Groups(ip);
    if (!groups) return true;

    const allZero = groups.every((g) => g === 0);
    if (allZero) return true; // :: unspecified

    const isLoopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
    if (isLoopback) return true; // ::1 loopback

    // IPv4-mapped IPv6 ::ffff:0:0/96
    const isIpv4Mapped =
      groups[0] === 0 &&
      groups[1] === 0 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0xffff;
    if (isIpv4Mapped) {
      const hi = groups[6]!;
      const lo = groups[7]!;
      return isRestrictedIpv4([(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff]);
    }

    // Link-local fe80::/10
    if ((groups[0]! & 0xffc0) === 0xfe80) return true;
    // Unique local fc00::/7
    if ((groups[0]! & 0xfe00) === 0xfc00) return true;

    return false;
  }
  return true;
}

export async function assertSafeUrl(
  rawUrl: string,
  options: { allowPrivateNet?: boolean } = {}
): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SsrfBlockedError(`Malformed URL: ${rawUrl}`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new SsrfBlockedError(`Blocked URL scheme "${parsed.protocol}"; only http: and https: are allowed.`);
  }

  if (options.allowPrivateNet) {
    return parsed;
  }

  const host = parsed.hostname.replace(/^\[/, '').replace(/\]$/, '');
  if (!host) {
    throw new SsrfBlockedError('URL hostname is empty.');
  }

  if (net.isIP(host) !== 0) {
    if (isPrivateOrRestrictedIp(host)) {
      throw new SsrfBlockedError(`SSRF blocked restricted IP address: ${host}`);
    }
    return parsed;
  }

  let addresses: Array<{ address: string; family: number }>;
  try {
    addresses = await lookup(host, { all: true, verbatim: true });
  } catch (err) {
    throw new SsrfBlockedError(`DNS lookup failed for "${host}": ${(err as Error).message}`);
  }

  if (addresses.length === 0) {
    throw new SsrfBlockedError(`DNS lookup returned no addresses for "${host}"`);
  }

  for (const entry of addresses) {
    if (isPrivateOrRestrictedIp(entry.address)) {
      throw new SsrfBlockedError(
        `SSRF blocked "${host}" resolving to restricted address ${entry.address}`
      );
    }
  }

  return parsed;
}
