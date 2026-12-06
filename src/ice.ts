// ICE candidate lines (RFC 8839 section 5.1) and STUN/TURN URIs (RFC 7064, RFC 7065).
export type CandType = 'host' | 'srflx' | 'prflx' | 'relay';
export type Side = 'local' | 'remote' | 'sdp';

export interface Candidate {
  id: string;
  side: Side;
  type: CandType;
  protocol: 'udp' | 'tcp';
  address: string;
  port: number;
  /** Transport between the browser and the TURN server ("udp" | "tcp" | "tls"). Only getStats() knows it; SDP does not carry it. */
  relayProtocol?: 'udp' | 'tcp' | 'tls';
  /** ICE server URL a local srflx/relay candidate came from (getStats RTCIceCandidateStats.url). */
  url?: string;
  tcpType?: string;
  priority?: number;
}

/** Parse "candidate:<foundation> <component> <transport> <priority> <address> <port> typ <type> [raddr .. rport ..] [tcptype ..] ...".
 * Accepts an optional leading "a=". Returns undefined for anything that is not a candidate line. */
export function parseCandidateLine(line: string, side: Side = 'sdp', id?: string): Candidate | undefined {
  const m = /^(?:a=)?candidate:(\S+)\s+(\d+)\s+(udp|tcp)\s+(\d+)\s+(\S+)\s+(\d+)\s+typ\s+(host|srflx|prflx|relay)(.*)$/i.exec(line.trim());
  if (!m) return undefined;
  const rest = m[8];
  const tcp = /\stcptype\s+(\S+)/i.exec(rest);
  return {
    id: id ?? `${side}:${m[1]}:${m[2]}:${m[5]}:${m[6]}`,
    side,
    type: m[7].toLowerCase() as CandType,
    protocol: m[3].toLowerCase() as 'udp' | 'tcp',
    address: m[5],
    port: Number(m[6]),
    priority: Number(m[4]),
    tcpType: tcp?.[1],
  };
}

/** All RTP component (1) candidates in an SDP blob, plus whether it signalled a=end-of-candidates. */
export function candidatesFromSdp(sdp: string, side: Side = 'sdp'): { candidates: Candidate[]; endOfCandidates: boolean } {
  const seen = new Set<string>();
  const candidates: Candidate[] = [];
  for (const raw of sdp.split(/\r?\n/)) {
    const c = parseCandidateLine(raw, side);
    if (!c || seen.has(c.id)) continue; // bundled m= sections repeat the same candidates
    seen.add(c.id);
    candidates.push(c);
  }
  return { candidates, endOfCandidates: /^a=end-of-candidates/m.test(sdp) };
}

export interface IceUrl {
  raw: string;
  scheme: 'stun' | 'stuns' | 'turn' | 'turns';
  host: string;
  port: number;
  /** Transport to the server. turns: is TLS over TCP (RFC 7065); turn: defaults to UDP unless ?transport=tcp. */
  transport: 'udp' | 'tcp' | 'tls';
}

/** RFC 7064/7065 URI: scheme:host[:port][?transport=udp|tcp]. Default ports 3478 (stun/turn) and 5349 (stuns/turns). */
export function parseIceUrl(raw: string): IceUrl | undefined {
  const m = /^(stuns?|turns?):(\[[^\]]+\]|[^:?]+)(?::(\d+))?(?:\?transport=(udp|tcp))?$/i.exec(raw.trim());
  if (!m) return undefined;
  const scheme = m[1].toLowerCase() as IceUrl['scheme'];
  const secure = scheme.endsWith('s');
  const t = m[4]?.toLowerCase();
  return {
    raw, scheme, host: m[2], port: m[3] ? Number(m[3]) : secure ? 5349 : 3478,
    transport: secure ? 'tls' : t === 'tcp' ? 'tcp' : 'udp',
  };
}

/** coturn "TURN REST API" usernames (use-auth-secret) are "<expiry unix timestamp><separator><user>", separator ":" by default.
 * Returns the expiry as a Date, or undefined if the username is not in that shape. */
export function restCredentialExpiry(username: string | undefined, separator = ':'): Date | undefined {
  if (!username) return undefined;
  const first = username.split(separator)[0];
  if (!/^\d{9,11}$/.test(first)) return undefined;
  return new Date(Number(first) * 1000);
}
