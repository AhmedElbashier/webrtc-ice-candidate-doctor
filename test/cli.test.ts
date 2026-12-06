import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const cli = (...a: string[]) => spawnSync(process.execPath, ['src/cli.ts', ...a, '--no-color'], { cwd: root, encoding: 'utf8' });

test('CLI exits 0 on a healthy dump and 2 when it finds an error', () => {
  assert.equal(cli('samples/01-office-wifi-ok.getstats.json').status, 0);
  const bad = cli('samples/02-4g-cgnat-no-turn.getstats.json');
  assert.equal(bad.status, 2);
  assert.match(bad.stdout, /SRFLX_CHECKS_UNANSWERED/);
});

test('CLI --json emits parseable reports and usage exits 64', () => {
  const r = cli('samples/05-answer-mdns-only.sdp', '--json');
  const j = JSON.parse(r.stdout);
  assert.equal(j[0].kind, 'sdp');
  assert.equal(cli().status, 64);
});
