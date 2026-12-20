import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseCandidateLine, candidatesFromSdp, parseIceUrl, restCredentialExpiry } from '../src/ice.ts';
import { scopeOf } from '../src/net.ts';

test('parses an RFC 8839 candidate line with raddr/rport', () => {
  const c = parseCandidateLine('a=candidate:842163049 1 udp 1677729535 203.0.113.10 54400 typ srflx raddr 192.168.1.23 rport 54400 generation 0');
  assert.equal(c?.type, 'srflx');
  assert.equal(c?.protocol, 'udp');
  assert.equal(c?.address, '203.0.113.10');
  assert.equal(c?.port, 54400);
  assert.equal(c?.priority, 1677729535);
});

test('parses tcptype on TCP candidates and rejects non-candidate lines', () => {
  assert.equal(parseCandidateLine('candidate:1 1 tcp 1518280447 192.168.1.23 9 typ host tcptype active')?.tcpType, 'active');
  assert.equal(parseCandidateLine('a=rtpmap:111 opus/48000/2'), undefined);
});

test('SDP: dedupes bundled candidates and sees a=end-of-candidates', () => {
  const line = 'a=candidate:1 1 udp 2122260223 192.168.1.23 56143 typ host';
  const r = candidatesFromSdp(`m=audio 9 x\r\n${line}\r\nm=video 9 x\r\n${line}\r\na=end-of-candidates\r\n`);
  assert.equal(r.candidates.length, 1);
  assert.ok(r.endOfCandidates);
});

test('RFC 7065 URIs: default ports and transports', () => {
  assert.deepEqual(parseIceUrl('turn:turn.example.com'), { raw: 'turn:turn.example.com', scheme: 'turn', host: 'turn.example.com', port: 3478, transport: 'udp' });
  assert.equal(parseIceUrl('turn:turn.example.com:3478?transport=tcp')?.transport, 'tcp');
  const s = parseIceUrl('turns:turn.example.com');
  assert.equal(s?.port, 5349);
  assert.equal(s?.transport, 'tls');
  assert.equal(parseIceUrl('turns:turn.example.com:443?transport=tcp')?.port, 443);
  assert.equal(parseIceUrl('https://example.com'), undefined);
});

test('coturn REST username: expiry timestamp before the separator', () => {
  assert.equal(restCredentialExpiry('1796547600:alice')?.toISOString(), '2026-12-06T09:00:00.000Z');
  assert.equal(restCredentialExpiry('alice'), undefined);
  assert.equal(restCredentialExpiry(undefined), undefined);
});

test('address scopes: mDNS, RFC 1918, RFC 6598 CGNAT, RFC 5737', () => {
  assert.equal(scopeOf('4a1f6c3e-2b7d-4e9a-9c1f-5d8e7a6b3c21.local'), 'mdns');
  assert.equal(scopeOf('172.20.4.31'), 'private');
  assert.equal(scopeOf('172.32.0.1'), 'public');
  assert.equal(scopeOf('100.64.0.1'), 'cgnat');
  assert.equal(scopeOf('100.127.255.254'), 'cgnat');
  assert.equal(scopeOf('100.128.0.1'), 'public');
  assert.equal(scopeOf('198.51.100.20'), 'documentation');
  assert.equal(scopeOf('fd00::1'), 'ipv6-ula');
});

test('IPv4-mapped IPv6 (RFC 4291 §2.5.5.2) delegates to IPv4 classification', () => {
  assert.equal(scopeOf('::ffff:192.168.1.5'), 'private');
  assert.equal(scopeOf('::ffff:100.64.0.1'), 'cgnat');
  assert.equal(scopeOf('::ffff:127.0.0.1'), 'loopback');
  assert.equal(scopeOf('::ffff:169.254.1.1'), 'link-local');
  assert.equal(scopeOf('::ffff:203.0.113.10'), 'documentation');
  assert.equal(scopeOf('::ffff:8.8.8.8'), 'public');
  assert.equal(scopeOf('::ffff:c0a8:0105'), 'private'); // hex-form of 192.168.1.5
  assert.equal(scopeOf('0:0:0:0:0:ffff:100.64.0.1'), 'cgnat'); // fully expanded mapped prefix
});

test('IPv6 zone IDs (RFC 4007) are stripped; full-form loopback classified', () => {
  assert.equal(scopeOf('fe80::1%eth0'), 'link-local');
  assert.equal(scopeOf('fe80::1%en0'), 'link-local');
  assert.equal(scopeOf('0:0:0:0:0:0:0:1'), 'loopback');
});

test('out-of-range IPv4 octets are not classified as addresses', () => {
  assert.equal(scopeOf('999.1.2.3'), 'hostname');
  assert.equal(scopeOf('1.2.3.256'), 'hostname');
  assert.equal(scopeOf('::ffff:999.1.2.3'), 'hostname');
});
