// Load an SDP, a getStats() snapshot, or a chrome://webrtc-internals dump into one normalized shape.
import { candidatesFromSdp, parseCandidateLine, type Candidate, type CandType } from './ice.ts';

export interface IceServer { urls: string[]; username?: string }
export interface Pair {
  id: string;
  localId: string;
  remoteId: string;
  state: string; // RTCStatsIceCandidatePairState: frozen | waiting | in-progress | failed | succeeded
  nominated: boolean;
  requestsSent: number;
  responsesReceived: number;
  requestsReceived: number;
  responsesSent: number;
}
export interface IceError { url?: string; address?: string; port?: number; errorCode: number; errorText?: string }

export interface Snapshot {
  label: string;
  kind: 'sdp' | 'getstats' | 'webrtc-internals';
  capturedAt?: Date;
  iceServers: IceServer[];
  iceTransportPolicy?: string;
  candidates: Candidate[];
  pairs: Pair[];
  selectedPairId?: string;
  iceState?: string;
  errors: IceError[];
  endOfCandidates?: boolean;
}

type Stat = Record<string, unknown> & { id: string; type: string };
const num = (v: unknown) => (typeof v === 'number' ? v : typeof v === 'string' && v.trim() !== '' && !isNaN(Number(v)) ? Number(v) : 0);
const str = (v: unknown) => (typeof v === 'string' ? v : v === undefined || v === null ? undefined : String(v));

function candidateFromStat(s: Stat): Candidate | undefined {
  const type = str(s.candidateType) as CandType | undefined;
  const address = str(s.address) ?? str(s.ip); // "ip" is the older name of the field
  if (!type || !address) return undefined;
  const rp = str(s.relayProtocol);
  return {
    id: s.id,
    side: s.type === 'remote-candidate' ? 'remote' : 'local',
    type,
    protocol: (str(s.protocol) ?? 'udp').toLowerCase() as 'udp' | 'tcp',
    address,
    port: num(s.port),
    relayProtocol: rp ? (rp.toLowerCase() as 'udp' | 'tcp' | 'tls') : undefined,
    url: str(s.url),
    tcpType: str(s.tcpType),
    priority: s.priority === undefined ? undefined : num(s.priority),
  };
}

function fromStats(stats: Stat[], snap: Snapshot): void {
  for (const s of stats) {
    if (s.type === 'local-candidate' || s.type === 'remote-candidate') {
      const c = candidateFromStat(s);
      if (c) snap.candidates.push(c);
    } else if (s.type === 'candidate-pair') {
      snap.pairs.push({
        id: s.id,
        localId: str(s.localCandidateId) ?? '',
        remoteId: str(s.remoteCandidateId) ?? '',
        state: str(s.state) ?? 'unknown',
        nominated: s.nominated === true || s.nominated === 'true',
        requestsSent: num(s.requestsSent),
        responsesReceived: num(s.responsesReceived),
        requestsReceived: num(s.requestsReceived),
        responsesSent: num(s.responsesSent),
      });
      if (s.selected === true || s.selected === 'true') snap.selectedPairId ??= s.id; // Firefox marks the pair itself
    } else if (s.type === 'transport') {
      if (s.selectedCandidatePairId) snap.selectedPairId = str(s.selectedCandidatePairId);
      if (s.iceState) snap.iceState = str(s.iceState);
    }
  }
}

function addSdp(sdp: unknown, side: 'local' | 'remote', snap: Snapshot): void {
  const text = typeof sdp === 'string' ? sdp : (sdp as { sdp?: string } | undefined)?.sdp;
  if (!text) return;
  for (const c of candidatesFromSdp(text, side).candidates) {
    // getStats is authoritative; only add SDP candidates it does not already list
    if (!snap.candidates.some((k) => k.side === side && k.address === c.address && k.port === c.port && k.protocol === c.protocol)) snap.candidates.push(c);
  }
}

function addConfig(cfg: unknown, snap: Snapshot): void {
  if (!cfg) return;
  if (typeof cfg === 'string') {
    // webrtc-internals prints the configuration as text: "{ iceServers: [turn:host:3478?transport=udp, ...], iceTransportPolicy: all, ... }"
    const urls = cfg.match(/\b(?:stuns?|turns?):[^\s,\]}]+/g) ?? [];
    if (urls.length) snap.iceServers.push({ urls });
    const p = /iceTransportPolicy:\s*"?(\w+)/.exec(cfg);
    if (p) snap.iceTransportPolicy = p[1];
    return;
  }
  const c = cfg as { iceServers?: { urls?: string | string[]; url?: string; username?: string }[]; iceTransportPolicy?: string };
  for (const s of c.iceServers ?? []) {
    const urls = Array.isArray(s.urls) ? s.urls : s.urls ? [s.urls] : s.url ? [s.url] : [];
    snap.iceServers.push({ urls, username: s.username }); // credential is never read
  }
  if (c.iceTransportPolicy) snap.iceTransportPolicy = c.iceTransportPolicy;
}

function toError(e: unknown): IceError | undefined {
  if (!e) return undefined;
  if (typeof e === 'string') {
    // webrtc-internals update log text, e.g. "url: turn:... address: ... port: ... errorCode: 701 errorText: ..."
    const code = /errorCode:\s*(\d+)/.exec(e);
    if (!code) return undefined;
    return {
      errorCode: Number(code[1]),
      url: /url:\s*(\S+)/.exec(e)?.[1],
      address: /address:\s*(\S+)/.exec(e)?.[1],
      port: /port:\s*(\d+)/.exec(e) ? Number(/port:\s*(\d+)/.exec(e)![1]) : undefined,
      errorText: /errorText:\s*(.+)$/.exec(e)?.[1]?.trim(),
    };
  }
  const o = e as Record<string, unknown>;
  if (o.errorCode === undefined) return undefined;
  return { errorCode: num(o.errorCode), url: str(o.url), address: str(o.address), port: o.port === undefined ? undefined : num(o.port), errorText: str(o.errorText) };
}

const empty = (label: string, kind: Snapshot['kind']): Snapshot => ({ label, kind, iceServers: [], candidates: [], pairs: [], errors: [] });

/** webrtc-internals keeps each stat field as a time series under "<statId>-<field>"; keep the last value of each. */
function internalsStats(raw: Record<string, { statsType?: string; values?: string | unknown[] }>): Stat[] {
  const byId = new Map<string, Stat>();
  for (const [key, series] of Object.entries(raw)) {
    const cut = key.lastIndexOf('-');
    if (cut <= 0 || !series?.statsType) continue;
    const id = key.slice(0, cut), field = key.slice(cut + 1);
    let values: unknown[] = [];
    try { values = typeof series.values === 'string' ? JSON.parse(series.values) : series.values ?? []; } catch { continue; }
    const stat = byId.get(id) ?? ({ id, type: series.statsType } as Stat);
    stat[field] = values.at(-1);
    byId.set(id, stat);
  }
  return [...byId.values()];
}

/** Turn a file's text into one or more snapshots. JSON shapes accepted:
 *  - getStats snapshot: { capturedAt?, rtcConfiguration?, stats: RTCStats[] | {id: RTCStats}, iceCandidateErrors?, localDescription?, remoteDescription? }
 *  - a bare RTCStats[] array (e.g. [...await pc.getStats()].map(([, s]) => s))
 *  - a chrome://webrtc-internals dump: { PeerConnections: { <id>: { rtcConfiguration, stats, updateLog } } } (best effort)
 *  Anything else is read as SDP text. */
export function load(text: string, label: string): Snapshot[] {
  const t = text.trim();
  if (!t.startsWith('{') && !t.startsWith('[')) {
    const snap = empty(label, 'sdp');
    const { candidates, endOfCandidates } = candidatesFromSdp(text, 'sdp');
    snap.candidates = candidates;
    snap.endOfCandidates = endOfCandidates;
    return [snap];
  }
  const j = JSON.parse(t);
  if (j && typeof j === 'object' && !Array.isArray(j) && j.PeerConnections) {
    return Object.entries(j.PeerConnections as Record<string, Record<string, unknown>>).map(([id, pc]) => {
      const snap = empty(`${label} [${id}]`, 'webrtc-internals');
      addConfig(pc.rtcConfiguration, snap);
      fromStats(internalsStats((pc.stats ?? {}) as never), snap);
      for (const u of (pc.updateLog ?? []) as { type?: string; value?: unknown }[]) {
        if (u.type === 'icecandidateerror') { const e = toError(u.value); if (e) snap.errors.push(e); }
        if (u.type === 'iceconnectionstatechange' && typeof u.value === 'string') snap.iceState = u.value.replace(/"/g, '');
      }
      return snap;
    });
  }
  const snap = empty(label, 'getstats');
  const stats: Stat[] = Array.isArray(j) ? j : Array.isArray(j.stats) ? j.stats : Object.values(j.stats ?? {});
  fromStats(stats, snap);
  addConfig(j.rtcConfiguration, snap);
  if (j.capturedAt) snap.capturedAt = new Date(j.capturedAt);
  if (j.iceConnectionState && !snap.iceState) snap.iceState = j.iceConnectionState;
  for (const e of j.iceCandidateErrors ?? []) { const x = toError(e); if (x) snap.errors.push(x); }
  addSdp(j.localDescription, 'local', snap);
  addSdp(j.remoteDescription, 'remote', snap);
  return [snap];
}

export { parseCandidateLine };
