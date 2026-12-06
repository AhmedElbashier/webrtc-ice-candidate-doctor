#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { basename } from 'node:path';
import { load } from './input.ts';
import { analyze, type Severity, type Counts } from './analyze.ts';

const args = process.argv.slice(2);
const json = args.includes('--json');
const color = !args.includes('--no-color') && (process.stdout.isTTY || args.includes('--color'));
const nowIdx = args.indexOf('--now');
const now = nowIdx >= 0 ? new Date(args[nowIdx + 1]) : new Date();
const files = args.filter((a, i) => !a.startsWith('--') && args[i - 1] !== '--now');
if (!files.length || isNaN(now.getTime())) {
  console.error('usage: webrtc-ice-candidate-doctor <offer.sdp | getstats.json | webrtc_internals_dump.json>... [--now ISO-time] [--json] [--color|--no-color]');
  process.exit(64);
}
const paint = (code: string, s: string) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
const TAG: Record<Severity, string> = { error: paint('1;31', 'ERROR'), warn: paint('33', 'WARN '), info: paint('36', 'INFO '), ok: paint('32', 'OK   ') };
const fmtCounts = (c: Counts) => `host ${c.host}, mdns ${c.mdns}, srflx ${c.srflx}, prflx ${c.prflx}, relay ${c.relay}`;

let worst = 0;
const out: unknown[] = [];
for (const file of files) {
  for (const snap of load(readFileSync(file, 'utf8'), basename(file))) {
    const r = analyze(snap, { now });
    if (r.findings.some((f) => f.severity === 'error')) worst = 2;
    if (json) { out.push(r); continue; }
    console.log(paint('1', `== ${r.label}`) + `  (${r.kind})`);
    console.log(`  ${r.kind === 'sdp' ? 'candidates' : 'local     '}  ${fmtCounts(r.local)}${r.relayTransports.length ? `  | relay via ${r.relayTransports.join('/')}` : ''}`);
    if (r.kind !== 'sdp') console.log(`  remote      ${fmtCounts(r.remote)}`);
    if (r.turnUrls.length) console.log(`  TURN URLs   ${r.turnUrls.map((u) => `${u.scheme}:${u.host}:${u.port}/${u.transport}`).join(', ')}`);
    for (const f of r.findings) console.log(`    ${TAG[f.severity]} ${f.code.padEnd(24)} ${f.message}`);
    console.log(paint('1', '  Diagnosis:'));
    for (const v of r.verdict) console.log(`    -> ${v}`);
    console.log();
  }
}
if (json) console.log(JSON.stringify(out, null, 2));
process.exit(worst);
