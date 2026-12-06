// Why does a WebRTC call connect on office Wi-Fi and fail on 4G/CGNAT, a hotel, or a corporate network?
// Reads the candidates each side gathered, the candidate-pair checks (RFC 8445), the TURN URLs in the
// RTCConfiguration (RFC 7065) and any icecandidateerror events, and names the missing path.
import { parseIceUrl, restCredentialExpiry, type Candidate, type IceUrl } from './ice.ts';
import { scopeOf, SCOPE_LABEL } from './net.ts';
import type { Pair, Snapshot } from './input.ts';

export type Severity = 'error' | 'warn' | 'info' | 'ok';
export interface Finding { severity: Severity; code: string; message: string }
export interface Counts { host: number; mdns: number; srflx: number; prflx: number; relay: number }
export interface Report {
  label: string;
  kind: Snapshot['kind'];
  local: Counts;
  remote: Counts;
  relayTransports: string[];
  turnUrls: IceUrl[];
  selected?: { pair: Pair; local?: Candidate; remote?: Candidate };
  pairs: { total: number; succeeded: number; failed: number };
  findings: Finding[];
  verdict: string[];
}

/** STUN/TURN error codes a browser can surface in RTCPeerConnectionIceErrorEvent.errorCode. */
export const TURN_ERRORS: Record<number, string> = {
  300: 'Try Alternate: the server redirected the client (RFC 8489)',
  400: 'Bad Request (RFC 8489)',
  401: 'Unauthorized: the server rejected the username/credential (RFC 8489 long-term credentials)',
  403: 'Forbidden: valid request refused by server policy (RFC 8656)',
  437: 'Allocation Mismatch (RFC 8656)',
  438: 'Stale Nonce (RFC 8489)',
  441: 'Wrong Credentials: credentials differ from the ones that created the allocation (RFC 8656)',
  442: 'Unsupported Transport Protocol (RFC 8656)',
  486: 'Allocation Quota Reached for this user (RFC 8656)',
  508: 'Insufficient Capacity: the server has no relay ports left (RFC 8656)',
  701: 'server not reachable: no host candidate got a response from it (W3C webrtc-pc, outside the STUN error range)',
};

const count = (cs: Candidate[]): Counts => ({
  host: cs.filter((c) => c.type === 'host' && scopeOf(c.address) !== 'mdns').length,
  mdns: cs.filter((c) => c.type === 'host' && scopeOf(c.address) === 'mdns').length,
  srflx: cs.filter((c) => c.type === 'srflx').length,
  prflx: cs.filter((c) => c.type === 'prflx').length,
  relay: cs.filter((c) => c.type === 'relay').length,
});

export const describe = (c?: Candidate) =>
  !c ? '?' : `${c.type}${c.type === 'relay' && c.relayProtocol ? `(${c.relayProtocol})` : ''} ${c.protocol} ${c.address}:${c.port} [${SCOPE_LABEL[scopeOf(c.address)]}]`;

export function analyze(snap: Snapshot, opts: { now?: Date } = {}): Report {
  const f: Finding[] = [];
  const add = (severity: Severity, code: string, message: string) => f.push({ severity, code, message });
  const sdp = snap.kind === 'sdp';
  const mine = snap.candidates.filter((c) => c.side === (sdp ? 'sdp' : 'local'));
  const theirs = snap.candidates.filter((c) => c.side === 'remote');
  const local = count(mine), remote = count(theirs);
  const byId = new Map(snap.candidates.map((c) => [c.id, c]));
  const turnUrls = snap.iceServers.flatMap((s) => s.urls).map(parseIceUrl).filter((u): u is IceUrl => !!u && u.scheme.startsWith('turn'));
  const relays = mine.filter((c) => c.type === 'relay');
  const relayTransports = [...new Set(relays.map((c) => c.relayProtocol).filter((x): x is 'udp' | 'tcp' | 'tls' => !!x))];
  const succeeded = snap.pairs.filter((p) => p.state === 'succeeded');
  const failedPairs = snap.pairs.filter((p) => p.state === 'failed');
  const selPair = snap.pairs.find((p) => p.id === snap.selectedPairId) ?? succeeded.find((p) => p.nominated);
  const selected = selPair ? { pair: selPair, local: byId.get(selPair.localId), remote: byId.get(selPair.remoteId) } : undefined;
  const iceFailed = snap.iceState === 'failed' || (!selected && snap.pairs.length > 0 && succeeded.length === 0 && failedPairs.length === snap.pairs.length);
  const who = sdp ? 'this SDP' : 'the local side';

  // --- what got gathered
  if (!mine.length) {
    if (sdp) add('info', 'NO_CANDIDATES_IN_SDP', 'no a=candidate lines: candidates were trickled separately (onicecandidate), so this SDP alone shows nothing');
    else add('error', 'NO_LOCAL_CANDIDATES', 'the dump has no local candidates at all');
  }
  for (const c of mine.filter((c) => c.type === 'host' && scopeOf(c.address) === 'cgnat'))
    add('info', 'CGNAT_HOST', `host ${c.address} is RFC 6598 shared space (100.64.0.0/10): the carrier's NAT (CGNAT) sits between this device and the internet, so the srflx address is the carrier's, shared with other subscribers`);
  if (mine.length && local.mdns && local.mdns === mine.length)
    add('warn', 'MDNS_ONLY', `${who} offers only mDNS .local host candidates: the peer must resolve them via multicast DNS on the same LAN, and no server-reflexive or relay path exists`);
  else if (mine.length && local.srflx + local.prflx + local.relay === 0)
    add('error', 'HOST_ONLY', `${who} has only host candidates: no STUN or TURN server answered (or none is configured). Outside one LAN there is no reachable address`);
  if (theirs.length && remote.mdns === theirs.length)
    add('warn', 'REMOTE_MDNS_ONLY', 'the remote side offered only .local names: servers (SFUs, gateways, PBXs) usually cannot resolve them; give the remote a STUN/TURN server or a public host candidate');

  if (!relays.length && mine.length) {
    const why = !snap.iceServers.length ? (sdp ? '' : ' and the dump shows no iceServers') : !turnUrls.length ? ' and the RTCConfiguration has no turn:/turns: URL' : '';
    const sev: Severity = iceFailed || snap.iceTransportPolicy === 'relay' ? 'error' : 'warn';
    add(sev, 'NO_RELAY_CANDIDATES', `${who} has no relay candidate${why}: when every direct path is blocked there is nothing to fall back on`);
  }
  if (relays.length && relayTransports.length && relayTransports.every((t) => t === 'udp'))
    add('warn', 'RELAY_UDP_ONLY', 'every relay candidate was allocated over UDP: on networks that block UDP there is no TURN-over-TCP/TLS fallback');
  if (turnUrls.length && turnUrls.every((u) => u.transport === 'udp'))
    add('warn', 'TURN_URLS_UDP_ONLY', `TURN URLs are UDP only (${turnUrls.map((u) => u.raw).join(', ')}): add turn:...?transport=tcp and turns:...:443 for networks that only allow TCP/443`);
  if (sdp && relays.length)
    add('info', 'RELAY_TRANSPORT_UNKNOWN', 'SDP shows relay candidates but not how they reach the TURN server (UDP, TCP or TLS); use getStats() relayProtocol');

  // --- TURN credentials and errors
  const now = snap.capturedAt ?? opts.now;
  for (const s of snap.iceServers) {
    const exp = restCredentialExpiry(s.username);
    if (exp && now && s.urls.some((u) => /^turns?:/i.test(u))) {
      const left = Math.round((exp.getTime() - now.getTime()) / 1000);
      if (left <= 0) add('error', 'TURN_CREDENTIAL_EXPIRED', `TURN REST username "${s.username}" expired at ${exp.toISOString()}, ${-left} s before this capture: coturn (use-auth-secret) rejects it`);
      else add('info', 'TURN_CREDENTIAL_EXPIRY', `TURN REST username expires at ${exp.toISOString()} (${left} s after this capture)`);
    }
  }
  const errs = new Map<string, { code: number; n: number; text?: string }>();
  for (const e of snap.errors) {
    const k = `${e.url ?? '?'}|${e.errorCode}`;
    const prev = errs.get(k);
    errs.set(k, { code: e.errorCode, n: (prev?.n ?? 0) + 1, text: e.errorText });
  }
  for (const [k, e] of errs) {
    const url = k.split('|')[0];
    const isTurn = /^turns?:/i.test(url);
    const meaning = TURN_ERRORS[e.code] ?? 'unrecognised code';
    const sev: Severity = isTurn && !relays.length ? 'error' : 'warn';
    const code = e.code === 701 ? (isTurn ? 'TURN_UNREACHABLE' : 'STUN_UNREACHABLE') : e.code === 401 || e.code === 441 ? 'TURN_AUTH_FAILED' : 'ICE_SERVER_ERROR';
    add(sev, code, `${url}: errorCode ${e.code} x${e.n}, ${meaning}`);
  }

  // --- connectivity checks (RFC 8445 section 7.2)
  const unanswered = snap.pairs.filter((p) => {
    const l = byId.get(p.localId), r = byId.get(p.remoteId);
    return p.requestsSent > 0 && p.responsesReceived === 0 && (l?.type === 'srflx' || r?.type === 'srflx' || l?.type === 'prflx' || r?.type === 'prflx');
  });
  if (unanswered.length) {
    const sent = unanswered.reduce((a, p) => a + p.requestsSent, 0);
    add(succeeded.length ? 'warn' : 'error', 'SRFLX_CHECKS_UNANSWERED',
      `${unanswered.length} pair(s) via a server-reflexive address sent ${sent} STUN checks and got 0 responses: the NAT mapping the STUN server saw is not one the peer can use (endpoint-dependent "symmetric" NAT, CGNAT) or UDP is filtered`);
  }
  if (snap.pairs.length) add('info', 'PAIRS', `${snap.pairs.length} candidate pair(s): ${succeeded.length} succeeded, ${failedPairs.length} failed, ${snap.pairs.length - succeeded.length - failedPairs.length} other`);
  if (iceFailed) add('error', 'ICE_FAILED', 'no candidate pair succeeded: ICE state failed');
  else if (snap.iceState === 'disconnected') add('warn', 'ICE_DISCONNECTED', 'ICE is disconnected: consent checks on the selected pair stopped getting answers (RFC 7675), e.g. the network changed or the path started dropping packets');

  if (selected) {
    const l = selected.local, r = selected.remote;
    add('ok', 'SELECTED_PAIR', `${describe(l)}  <->  ${describe(r)}${selected.pair.nominated ? ' (nominated)' : ''}`);
    if (l?.type === 'relay' && (l.relayProtocol === 'tcp' || l.relayProtocol === 'tls'))
      add('info', 'RELAYED_OVER_TCP', `media is relayed over TURN/${l.relayProtocol.toUpperCase()}: it works where UDP is blocked, but a lost packet stalls the ones behind it (TCP head-of-line blocking)`);
  }

  return { label: snap.label, kind: snap.kind, local, remote, relayTransports, turnUrls, selected, pairs: { total: snap.pairs.length, succeeded: succeeded.length, failed: failedPairs.length }, findings: f, verdict: verdict(f, !!selected) };
}

function verdict(f: Finding[], connected: boolean): string[] {
  const has = (c: string) => f.some((x) => x.code === c);
  const out: string[] = [];
  if (has('TURN_CREDENTIAL_EXPIRED')) out.push('Expired TURN REST credentials. Mint them per session right before new RTCPeerConnection() and pick a TTL longer than the longest call plus reconnects; a 401 on Allocate is what an expired username looks like.');
  else if (has('TURN_AUTH_FAILED')) out.push('TURN rejected the credentials. With coturn use-auth-secret the password must be base64(HMAC-SHA1(static-auth-secret, username)) and the username "<expiry>:<user>"; check the secret matches on both ends and the clocks agree.');
  if (has('TURN_UNREACHABLE') && has('TURN_URLS_UDP_ONLY')) out.push('UDP to the TURN server never got an answer and there is no TCP/TLS TURN URL. On networks that only let TCP/443 out, add turns:turn.example.com:443?transport=tcp (coturn tls-listening-port=443 with cert/pkey).');
  else if (has('TURN_UNREACHABLE')) out.push('The TURN server did not answer: check DNS, firewall/security group for listening-port (3478 udp+tcp) and tls-listening-port, and that external-ip is set if coturn runs behind NAT.');
  if (!out.length && has('SRFLX_CHECKS_UNANSWERED') && has('NO_RELAY_CANDIDATES')) out.push('Direct paths failed (endpoint-dependent/CGNAT mapping or UDP filtering) and there is no TURN relay to fall back on. Add a TURN server with UDP, TCP and TLS/443 URLs; test it with iceTransportPolicy: "relay".');
  if (!out.length && has('HOST_ONLY')) out.push('Only host addresses were gathered. Configure STUN and TURN, then confirm srflx and relay candidates show up (iceTransportPolicy: "relay" isolates TURN).');
  if (!out.length && (has('MDNS_ONLY') || has('REMOTE_MDNS_ONLY'))) out.push('Only .local mDNS host candidates are on offer. That works on one LAN; anywhere else it needs STUN/TURN candidates, and many servers cannot resolve .local at all.');
  if (!out.length && has('NO_RELAY_CANDIDATES')) out.push('Works here, but without a relay candidate this call fails on networks where direct UDP paths are blocked. Add TURN before users hit it.');
  if (!out.length && (has('RELAY_UDP_ONLY') || has('TURN_URLS_UDP_ONLY'))) out.push('Relay exists but only over UDP. Add TURN over TCP and TLS on 443 for hotel and corporate networks.');
  if (!out.length && connected) out.push('Looks healthy: a pair succeeded and fallbacks are in place.');
  if (!out.length) out.push('Not enough data to name a cause: capture getStats() (candidates + candidate-pairs + transport) after ICE fails.');
  return out;
}
