// Public-IP classification and DNS-over-HTTPS resolution for SSRF defense.
// The worker only connects to addresses that were verified public here,
// which prevents DNS-rebinding to private/reserved targets.

export function parseIPv4(ip: string): number[] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const out: number[] = [];
  for (const p of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}

export function isPublicIPv4(ip: string): boolean {
  const o = parseIPv4(ip);
  if (!o) return false;
  const [a, b, c] = o;
  if (a === 0) return false; // "this host on this network" /8
  if (a === 10) return false; // private
  if (a === 127) return false; // loopback
  if (a === 169 && b === 254) return false; // link-local (incl. cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return false; // private
  if (a === 192 && b === 0 && c === 0) return false; // IETF protocol assignments /24
  if (a === 192 && b === 0 && c === 2) return false; // TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return false; // 6to4 relay anycast (deprecated)
  if (a === 192 && b === 168) return false; // private
  if (a === 198 && (b === 18 || b === 19)) return false; // benchmarking
  if (a === 198 && b === 51 && c === 100) return false; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return false; // TEST-NET-3
  if (a >= 224) return false; // multicast + reserved + broadcast
  if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT shared address space
  return true;
}

export function parseIPv6(ip: string): number[] | null {
  let s = ip.trim().toLowerCase();
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  if (!s.includes(':')) return null;
  // Embedded IPv4 tail
  let v4tail: number[] = [];
  const lastColon = s.lastIndexOf(':');
  const tail = s.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseIPv4(tail);
    if (!v4) return null;
    v4tail = [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]];
    let headPart = s.slice(0, lastColon);
    if (headPart.endsWith(':')) headPart += ':'; // '::a.b.c.d' -> head '::'
    const head = expandIPv6Head(headPart, 6);
    if (!head) return null;
    return [...head, ...v4tail];
  }
  return expandIPv6Head(s, 8);
}

function expandIPv6Head(s: string, groups: number): number[] | null {
  const dbl = s.indexOf('::');
  let parts: string[];
  if (dbl >= 0) {
    if (s.indexOf('::', dbl + 2) >= 0) return null;
    const left = s.slice(0, dbl) ? s.slice(0, dbl).split(':') : [];
    const right = s.slice(dbl + 2) ? s.slice(dbl + 2).split(':') : [];
    const missing = groups - left.length - right.length;
    if (missing < 1) return null;
    parts = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    parts = s.split(':');
  }
  if (parts.length !== groups) return null;
  const out: number[] = [];
  for (const p of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
    out.push(parseInt(p, 16));
  }
  return out;
}

export function isPublicIPv6(ip: string): boolean {
  const g = parseIPv6(ip);
  if (!g) return false;
  const [a, b] = g;
  // IPv4-mapped / compatible: judge by embedded v4
  if (g.slice(0, 5).every((x) => x === 0) && (g[5] === 0xffff || g[5] === 0)) {
    const v4 = `${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}`;
    if (v4 === '0.0.0.1' || v4 === '0.0.0.0') return false;
    return isPublicIPv4(v4);
  }
  if (g.every((x) => x === 0)) return false; // ::
  if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return false; // ::1
  if ((a & 0xfe00) === 0xfc00) return false; // fc00::/7 unique local
  if ((a & 0xffc0) === 0xfe80) return false; // fe80::/10 link local
  if ((a & 0xff00) === 0xff00) return false; // multicast
  if (a === 0x0100 && (b & 0xffc0) === 0) return false; // 100::/64 discard
  if (a === 0x2001 && b === 0x0db8) return false; // documentation
  if (a === 0x2001 && (b & 0xfff0) === 0x0010) return false; // ORCHID (deprecated range)
  if (a === 0x2001 && b === 0x0002) return false; // benchmarking 2001:2::/48
  if ((a & 0xe000) !== 0x2000) return false; // only global unicast 2000::/3
  return true;
}

export function isPublicIP(ip: string): boolean {
  return ip.includes(':') ? isPublicIPv6(ip) : isPublicIPv4(ip);
}

const HOSTNAME_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;

export function isValidHostname(host: string): boolean {
  return HOSTNAME_RE.test(host) && !/^\d+\.\d+\.\d+\.\d+$/.test(host);
}

interface DohAnswer { name: string; type: number; TTL: number; data: string }
interface DohResponse { Status: number; Answer?: DohAnswer[] }

async function dohQuery(name: string, type: 'A' | 'AAAA'): Promise<string[]> {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`;
  const res = await fetch(url, { headers: { accept: 'application/dns-json' } });
  if (!res.ok) throw new Error('DNS resolution failed');
  const json = (await res.json()) as DohResponse;
  if (json.Status !== 0) throw new Error('DNS resolution failed');
  const want = type === 'A' ? 1 : 28;
  return (json.Answer ?? []).filter((a) => a.type === want).map((a) => a.data.trim());
}

/**
 * Resolve a host to a verified public IP literal.
 * IP literals are validated directly; hostnames are resolved via DoH and
 * every returned address must be public, then the first is used.
 */
export async function resolvePublicHost(hostRaw: string): Promise<string> {
  const host = hostRaw.trim().replace(/^\[|\]$/g, '');
  if (parseIPv4(host) || host.includes(':')) {
    if (!isPublicIP(host)) throw new Error('Target address is not a public IP');
    return host;
  }
  if (!isValidHostname(host)) throw new Error('Invalid host');
  const [v4, v6] = await Promise.all([
    dohQuery(host, 'A').catch(() => [] as string[]),
    dohQuery(host, 'AAAA').catch(() => [] as string[]),
  ]);
  const all = [...v4, ...v6];
  if (all.length === 0) throw new Error('DNS resolution returned no addresses');
  for (const ip of all) {
    if (!isPublicIP(ip)) throw new Error('Target resolves to a non-public address');
  }
  return all[0];
}
