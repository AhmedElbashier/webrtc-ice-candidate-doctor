// Address classification for ICE candidates.
export type Scope = 'mdns' | 'private' | 'cgnat' | 'loopback' | 'link-local' | 'documentation' | 'public' | 'ipv6-ula' | 'ipv6' | 'hostname';

const v4 = (s: string) => {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  return m ? m.slice(1).map(Number) : undefined;
};

/** Where an address lives. mDNS = a random "<uuid>.local" name a browser puts in place of a host IP. */
export function scopeOf(addr: string): Scope {
  const a = addr.trim().replace(/^\[|\]$/g, '').toLowerCase();
  if (a.endsWith('.local')) return 'mdns';
  const o = v4(a);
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
    if (a === '::1') return 'loopback';
    return 'ipv6';
  }
  return 'hostname';
}

export const SCOPE_LABEL: Record<Scope, string> = {
  mdns: 'mDNS .local name', private: 'RFC 1918 private', cgnat: 'RFC 6598 CGNAT', loopback: 'loopback', 'link-local': 'link-local',
  documentation: 'public (RFC 5737 doc range)', public: 'public', 'ipv6-ula': 'IPv6 ULA', ipv6: 'IPv6', hostname: 'hostname',
};
