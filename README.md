# webrtc-ice-candidate-doctor

[![ci](https://github.com/AhmedElbashier/webrtc-ice-candidate-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/AhmedElbashier/webrtc-ice-candidate-doctor/actions/workflows/ci.yml)

Your WebRTC call works on office Wi-Fi. On 4G, in a hotel, or behind a corporate firewall, `iceConnectionState` goes to `failed`. The answer is usually already in the candidates and candidate pairs. This CLI reads them and tells you which path is missing.

It reads any of these:

- an **SDP** offer or answer (the `a=candidate` lines),
- a **getStats() snapshot** as JSON (`local-candidate`, `remote-candidate`, `candidate-pair`, `transport`), optionally with the `RTCConfiguration` and the `icecandidateerror` events you recorded,
- a **chrome://webrtc-internals dump** (best effort: last value of each stat series, `rtcConfiguration` text, `icecandidateerror` entries in the update log).

Zero runtime dependencies. Node 22.18+ runs the TypeScript directly.

![terminal output for sample 02](docs/terminal-02.png)

## Usage

```bash
git clone https://github.com/AhmedElbashier/webrtc-ice-candidate-doctor
cd webrtc-ice-candidate-doctor
npm install        # dev dependencies only (typescript, @types/node)
npm test
node src/cli.ts samples/*                       # all five synthetic samples
node src/cli.ts my-dump.json --json             # machine-readable
node src/cli.ts offer.sdp answer.sdp
```

The exit code is 2 when any finding is an error, so you can run it on recorded dumps in CI.

### Capturing a getStats() snapshot

```js
const pc = new RTCPeerConnection(config);
const iceErrors = [];
pc.addEventListener('icecandidateerror', (e) =>
  iceErrors.push({ url: e.url, address: e.address, port: e.port, errorCode: e.errorCode, errorText: e.errorText }));

// after ICE fails (or any time)
const stats = [...(await pc.getStats()).values()];
const { iceServers, iceTransportPolicy } = pc.getConfiguration();
const dump = {
  capturedAt: new Date().toISOString(),
  rtcConfiguration: { iceTransportPolicy, iceServers: iceServers.map(({ urls, username }) => ({ urls, username })) }, // drop the credential
  iceCandidateErrors: iceErrors,
  stats,
};
console.log(JSON.stringify(dump));
```

The tool never reads a `credential` field, but don't put one in a file you share.

## What it checks

| Code | Severity | Meaning |
|---|---|---|
| `HOST_ONLY` | error | only host candidates: no STUN/TURN server answered, or none is configured |
| `MDNS_ONLY` / `REMOTE_MDNS_ONLY` | warn | only `<uuid>.local` host candidates (browsers hide host IPs behind mDNS names). Works on one LAN; servers often can't resolve `.local` |
| `CGNAT_HOST` | info | a host candidate in `100.64.0.0/10` (RFC 6598): the device sits behind carrier-grade NAT |
| `NO_RELAY_CANDIDATES` | error / warn | no `relay` candidate. Error when ICE failed or `iceTransportPolicy` is `relay` |
| `RELAY_UDP_ONLY` | warn | every relay candidate has `relayProtocol: "udp"`: no TURN over TCP/TLS fallback |
| `TURN_URLS_UDP_ONLY` | warn | no `turn:...?transport=tcp` and no `turns:` URL in the configuration |
| `RELAY_TRANSPORT_UNKNOWN` | info | SDP has relay candidates but SDP does not say how they reach the TURN server |
| `TURN_CREDENTIAL_EXPIRED` / `TURN_CREDENTIAL_EXPIRY` | error / info | coturn TURN REST username `"<expiry unix time>:<user>"` compared with the capture time |
| `TURN_AUTH_FAILED` | error | `errorCode` 401 or 441 from a TURN URL |
| `TURN_UNREACHABLE` / `STUN_UNREACHABLE` | error / warn | `errorCode` 701: no host candidate reached that server (W3C webrtc-pc) |
| `ICE_SERVER_ERROR` | warn / error | other STUN/TURN codes (403, 437, 438, 442, 486, 508, ...) with their RFC 8489/8656 meaning |
| `SRFLX_CHECKS_UNANSWERED` | error / warn | a pair through a server-reflexive (or peer-reflexive) address with `requestsSent > 0` and `responsesReceived == 0` |
| `ICE_FAILED` / `ICE_DISCONNECTED` | error / warn | no pair succeeded, or consent checks (RFC 7675) stopped getting answers |
| `SELECTED_PAIR` / `RELAYED_OVER_TCP` | ok / info | the selected pair, and whether media goes through TURN over TCP/TLS |
| `NO_CANDIDATES_IN_SDP` | info | the SDP carries no candidates: they were trickled separately |

## Sample output

The five files in [`samples/`](samples) are **synthetic examples**, not captures. They use RFC 1918, RFC 6598 (`100.64.0.0/10`) and RFC 5737 documentation addresses, and `example.com` names.

| Sample | Story | Verdict |
|---|---|---|
| `01-office-wifi-ok.getstats.json` | host to remote srflx succeeded; relay over UDP and TLS/443 available | healthy |
| `02-4g-cgnat-no-turn.getstats.json` | CGNAT host `100.72.14.9`, STUN only, 18 checks to the peer's srflx, 0 answers | no relay to fall back on |
| `03-hotel-udp-blocked.webrtc-internals.json` | UDP blocked: STUN and `turn:...:3478?transport=udp` both 701, host only | add TURN over TLS on 443 |
| `04-expired-turn-credentials.getstats.json` | REST username expired 2550 s before capture, 401 on all three TURN URLs | mint fresh credentials |
| `05-answer-mdns-only.sdp` | answer with three `.local` host candidates and nothing else | needs STUN/TURN |

Full output: [docs/demo-output.txt](docs/demo-output.txt). Test run: [docs/test-output.txt](docs/test-output.txt).

![three networks, three ICE outcomes](docs/ice-paths.png)

## The fixes

### Client: give ICE a relay on every transport

```js
new RTCPeerConnection({
  iceServers: [
    { urls: 'stun:turn.example.com:3478' },
    {
      urls: [
        'turn:turn.example.com:3478?transport=udp',
        'turn:turn.example.com:3478?transport=tcp',
        'turns:turn.example.com:443?transport=tcp', // TLS over TCP on 443 for networks that only allow HTTPS-like traffic
      ],
      username, credential, // short-lived, fetched from your backend per session
    },
  ],
});
```

To prove TURN works on its own, set `iceTransportPolicy: 'relay'` in a test build. The browser then only gathers relay candidates. If the call still connects, TURN is fine. If no relay candidate appears, look at the `icecandidateerror` codes.

### Server: coturn

```ini
listening-port=3478            # UDP and TCP (default)
tls-listening-port=443         # default is 5349; 443 gets through firewalls that only allow HTTPS ports
cert=/etc/coturn/fullchain.pem
pkey=/etc/coturn/privkey.pem
external-ip=198.51.100.20/10.0.0.5   # public/private when coturn runs behind NAT (cloud VM)
realm=turn.example.com
use-auth-secret                 # TURN REST API: time-limited credentials
static-auth-secret=<from your secret store, never in git>
min-port=49152                  # relay port range; open it in the firewall (UDP)
max-port=65535
```

With `use-auth-secret` the backend issues `username = "<expiry unix time>:<user>"` and `credential = base64(HMAC-SHA1(static-auth-secret, username))`. Once the expiry passes, Allocate gets 401. Give the TTL enough room for the longest call plus ICE restarts, and keep the clocks in sync.

Binding to 443 needs the capability to bind low ports (or a port forward). If 443 already serves HTTPS on that IP, use a second IP for TURN.

## Standards

- RFC 8445 (ICE): candidate types, pairs, checks, nomination
- RFC 8839: SDP `a=candidate` grammar
- RFC 8656 (TURN, obsoletes RFC 5766) and RFC 8489 (STUN error codes)
- RFC 7064 / RFC 7065: `stun:` / `turn:` / `turns:` URIs, default ports 3478 and 5349
- RFC 7675: ICE consent freshness
- RFC 4787 (NAT behaviour: endpoint-dependent mapping), RFC 6598 (CGNAT shared space), RFC 5737 (documentation addresses)
- W3C webrtc-pc (`icecandidateerror`, `errorCode` 701) and webrtc-stats (`RTCIceCandidatePairStats`, `relayProtocol`)
- coturn `turnserver.conf` options (`listening-port`, `tls-listening-port`, `external-ip`, `realm`, `use-auth-secret`, `static-auth-secret`)

## Limits

It reads what the browser recorded. It can't see the firewall or the NAT. "0 responses" means the checks went unanswered, not why. Use it to decide what to change, then confirm with a capture.

## Related

- [webrtc-sip-softphone](https://github.com/AhmedElbashier/webrtc-sip-softphone): a browser SIP softphone with a one-command Kamailio + FreeSWITCH lab.

MIT licensed. By [Ahmed Elbashier](https://ahmedelbashier-portfolio.netlify.app/).
