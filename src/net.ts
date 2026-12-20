// Address classification for ICE candidates.
export type Scope = 'mdns' | 'private' | 'cgnat' | 'loopback' | 'link-local' | 'documentation' | 'public' | 'ipv6-ula' | 'ipv6' | 'hostname';

const v4 = (s: string) => {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return undefined;
  const o = m.slice(1).map(Number);
  return o.every((n) => n <= 255) ? o : undefined;
};

/** Unwrap RFC 4291 §2.5.5.2 IPv4-mapped IPv6 (::ffff:a.b.c.d, hex, or the fully expanded prefix). */
const v4Mapped = (a: string) => {
  const m = /^(?:::ffff:|(?:0{1,4}:){5}ffff:)((?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-f]{1,4}):(?:[0-9a-f]{1,4}))$/.exec(a);
  if (!m) return undefined;
  const rest = m[1]!;
  if (rest.includes('.')) return rest;
  const [hi, lo] = rest.split(':').map((h) => parseInt(h, 16));
  return `${(hi! >> 8) & 0xff}.${hi! & 0xff}.${(lo! >> 8) & 0xff}.${lo! & 0xff}`;
};

/** Where an address lives. mDNS = a random "<uuid>.local" name a browser puts in place of a host IP. */
export function scopeOf(addr: string): Scope {
  // Strip brackets and RFC 4007 zone IDs (e.g. fe80::1%eth0) before classifying.
  const a = addr.trim().replace(/^\[|\]$/g, '').replace(/%.*$/, '').toLowerCase();
  if (a.endsWith('.local')) return 'mdns';
  const mapped = v4Mapped(a);
  if (mapped !== undefined && !v4(mapped)) return 'hostname';
  const o = v4(mapped ?? a);
  if (o) {
    const [x, y, z] = o;
    if (x === 10 || (x === 172 && y >= 16 && y <= 31) || (x === 192 && y === 168)) return 'private'; // RFC 1918
    if (x === 100 && y >= 64 && y <= 127) return 'cgnat'; // RFC 6598 shared address space
    if (x === 127) return 'loopback';
    if (x === 169 && y === 254) return 'link-local';
    if ((x === 192 && y === 0 && z === 2) || (x === 198 && y === 51 && z === 100) || (x === 203 && y === 0 && z === 113)) return 'documentation'; // RFC 5737
    return 'public';
  }
  if (a.includes(':')) {
    if (/^f[cd]/.test(a)) return 'ipv6-ula';
    if (/^fe[89ab]/.test(a)) return 'link-local';
    if (a === '::1' || a === '0:0:0:0:0:0:0:1') return 'loopback';
    return 'ipv6';
  }
  return 'hostname';
}

export const SCOPE_LABEL: Record<Scope, string> = {
  mdns: 'mDNS .local name', private: 'RFC 1918 private', cgnat: 'RFC 6598 CGNAT', loopback: 'loopback', 'link-local': 'link-local',
  documentation: 'public (RFC 5737 doc range)', public: 'public', 'ipv6-ula': 'IPv6 ULA', ipv6: 'IPv6', hostname: 'hostname',
};
