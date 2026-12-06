import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { load } from '../src/input.ts';
import { analyze, type Report } from '../src/analyze.ts';

const run = (f: string) => load(readFileSync(new URL(`../samples/${f}`, import.meta.url), 'utf8'), f).map((s) => analyze(s, { now: new Date('2026-12-06T08:00:00Z') }));
const codes = (r: Report, sev?: string) => r.findings.filter((f) => !sev || f.severity === sev).map((f) => f.code);

test('01 office Wi-Fi: host<->srflx selected, relay over UDP and TLS, no errors', () => {
  const [r] = run('01-office-wifi-ok.getstats.json');
  assert.deepEqual(codes(r, 'error'), []);
  assert.deepEqual(r.relayTransports.sort(), ['tls', 'udp']);
  assert.equal(r.selected?.local?.type, 'host');
  assert.equal(r.selected?.remote?.type, 'srflx');
  assert.equal(r.remote.mdns, 1);
  assert.ok(codes(r).includes('TURN_CREDENTIAL_EXPIRY'));
  assert.match(r.verdict[0], /healthy/);
});

test('02 4G/CGNAT without TURN: CGNAT host, unanswered srflx checks, no relay, ICE failed', () => {
  const [r] = run('02-4g-cgnat-no-turn.getstats.json');
  assert.ok(codes(r, 'info').includes('CGNAT_HOST'));
  for (const c of ['NO_RELAY_CANDIDATES', 'SRFLX_CHECKS_UNANSWERED', 'ICE_FAILED']) assert.ok(codes(r, 'error').includes(c), c);
  assert.match(r.findings.find((f) => f.code === 'SRFLX_CHECKS_UNANSWERED')!.message, /18 STUN checks and got 0 responses/);
  assert.match(r.findings.find((f) => f.code === 'NO_RELAY_CANDIDATES')!.message, /no turn:\/turns: URL/);
  assert.equal(r.selected, undefined);
  assert.match(r.verdict[0], /no TURN relay to fall back on/);
});

test('03 webrtc-internals dump, hotel blocks UDP: host only, 701 from STUN and TURN, UDP-only TURN URL', () => {
  const [r] = run('03-hotel-udp-blocked.webrtc-internals.json');
  assert.equal(r.kind, 'webrtc-internals');
  assert.equal(r.local.host, 1);
  assert.equal(r.remote.relay, 1);
  for (const c of ['HOST_ONLY', 'TURN_UNREACHABLE', 'ICE_FAILED']) assert.ok(codes(r, 'error').includes(c), c);
  assert.ok(codes(r, 'warn').includes('STUN_UNREACHABLE'));
  assert.ok(codes(r, 'warn').includes('TURN_URLS_UDP_ONLY'));
  assert.equal(r.pairs.failed, 2);
  assert.match(r.verdict[0], /turns:turn\.example\.com:443\?transport=tcp/);
});

test('04 expired TURN REST credentials: 401 on every TURN URL, expiry before capture', () => {
  const [r] = run('04-expired-turn-credentials.getstats.json');
  assert.ok(codes(r, 'error').includes('TURN_CREDENTIAL_EXPIRED'));
  assert.equal(codes(r).filter((c) => c === 'TURN_AUTH_FAILED').length, 3);
  assert.ok(!codes(r).includes('TURN_URLS_UDP_ONLY')); // tcp and turns:443 are configured
  assert.match(r.findings.find((f) => f.code === 'TURN_CREDENTIAL_EXPIRED')!.message, /2550 s before this capture/);
  assert.match(r.verdict[0], /^Expired TURN REST credentials/);
});

test('05 SDP answer with only mDNS host candidates', () => {
  const [r] = run('05-answer-mdns-only.sdp');
  assert.equal(r.kind, 'sdp');
  assert.equal(r.local.mdns, 3);
  assert.ok(codes(r, 'warn').includes('MDNS_ONLY'));
  assert.ok(codes(r, 'warn').includes('NO_RELAY_CANDIDATES'));
  assert.deepEqual(codes(r, 'error'), []);
});

test('relay over UDP only is flagged; relay over TLS selected is reported as TCP-relayed', () => {
  const stats = (rp: string, sel: boolean) => JSON.stringify({ stats: [
    { id: 'T', type: 'transport', selectedCandidatePairId: sel ? 'P' : undefined, iceState: 'connected' },
    { id: 'L', type: 'local-candidate', candidateType: 'relay', protocol: 'udp', relayProtocol: rp, address: '198.51.100.20', port: 50000 },
    { id: 'R', type: 'remote-candidate', candidateType: 'host', protocol: 'udp', address: '192.0.2.50', port: 40000 },
    { id: 'P', type: 'candidate-pair', localCandidateId: 'L', remoteCandidateId: 'R', state: 'succeeded', nominated: true, requestsSent: 3, responsesReceived: 3 },
  ] });
  const udp = analyze(load(stats('udp', true), 'x')[0]);
  assert.ok(codes(udp).includes('RELAY_UDP_ONLY'));
  const tls = analyze(load(stats('tls', true), 'y')[0]);
  assert.ok(!codes(tls).includes('RELAY_UDP_ONLY'));
  assert.ok(codes(tls).includes('RELAYED_OVER_TCP'));
});

test('iceTransportPolicy relay with no relay candidate is an error even before ICE fails', () => {
  const snap = load(JSON.stringify({ rtcConfiguration: { iceServers: [{ urls: 'turn:turn.example.com' }], iceTransportPolicy: 'relay' }, stats: [] }), 'z')[0];
  snap.candidates.push({ id: 'h', side: 'local', type: 'host', protocol: 'udp', address: '192.168.1.2', port: 1 });
  const r = analyze(snap);
  assert.ok(codes(r, 'error').includes('NO_RELAY_CANDIDATES'));
});

test('SDP with no candidates means trickle ICE, not a failure', () => {
  const [snap] = load('v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n', 's.sdp');
  const r = analyze(snap);
  assert.deepEqual(codes(r), ['NO_CANDIDATES_IN_SDP']);
});

test('the credential field is never read into the snapshot', () => {
  const [snap] = load(JSON.stringify({ rtcConfiguration: { iceServers: [{ urls: 'turn:t.example.com', username: 'u', credential: 'do-not-print' }] }, stats: [] }), 'c');
  assert.ok(!JSON.stringify(snap).includes('do-not-print'));
});
