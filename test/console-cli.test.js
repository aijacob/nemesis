import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { startConsole } from '../src/server/server.js';
import { saveRun } from '../src/store.js';
import { cli, tmpdir, FIXTURE } from './helpers/util.js';
import { HELP as SCAN } from '../src/commands/scan.js';
import pkg from '../src/version.js';

let srv;
let dir;
let cookie;

function req(p, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port: srv.port, path: p, method, headers: { host: `127.0.0.1:${srv.port}`, ...headers } }, (res) => {
      let data = '';
      res.on('data', (d) => (data += d));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    r.on('error', reject);
    if (body) r.end(body);
    else r.end();
  });
}

before(async () => {
  dir = tmpdir();
  saveRun(dir, { kind: 'scan', target: dir, startedAt: new Date().toISOString(), findings: [{ id: 'cccccccccccccccc', ruleId: 'NMS-INJ-001', title: 'x', severity: 'high', status: 'confirmed', file: 'a.js', line: 1 }], summary: { high: 1, total: 1 } });
  srv = await startConsole({ root: dir, port: 0 });
});

after(() => srv.server.close());

test('console refuses requests without the token', async () => {
  assert.equal((await req('/')).status, 401);
  assert.equal((await req('/api/runs')).status, 401);
  assert.equal((await req('/?t=wrong')).status, 403);
});

test('console refuses a foreign Host header (DNS rebinding)', async () => {
  const r = await req('/', { headers: { host: `evil.example:${srv.port}` } });
  assert.equal(r.status, 421);
});

test('token is exchanged for a strict cookie and the page has a nonce CSP', async () => {
  const token = new URL(srv.url).searchParams.get('t');
  const r = await req(`/?t=${token}`);
  assert.equal(r.status, 303);
  const set = r.headers['set-cookie'][0];
  assert.match(set, /HttpOnly/);
  assert.match(set, /SameSite=Strict/);
  cookie = set.split(';')[0];
  const page = await req('/', { headers: { cookie } });
  assert.equal(page.status, 200);
  assert.match(page.headers['content-security-policy'], /script-src 'nonce-[^']+'/);
  assert.doesNotMatch(page.headers['content-security-policy'], /unsafe-inline/);
  assert.doesNotMatch(page.body, /innerHTML/);
});

test('console API lists runs; writes need the custom header and a same origin', async () => {
  const runs = JSON.parse((await req('/api/runs', { headers: { cookie } })).body);
  assert.equal(runs.length, 1);
  const body = JSON.stringify({ fingerprint: 'cccccccccccccccc', reason: 'ok for test' });
  assert.equal((await req('/api/suppress', { method: 'POST', headers: { cookie, 'content-type': 'application/json' }, body })).status, 403);
  assert.equal((await req('/api/suppress', { method: 'POST', headers: { cookie, 'x-nemesis': '1', origin: 'https://evil.example' }, body })).status, 403);
  const ok = await req('/api/suppress', { method: 'POST', headers: { cookie, 'x-nemesis': '1', origin: `http://127.0.0.1:${srv.port}` }, body });
  assert.equal(ok.status, 200);
  assert.ok(fs.readFileSync(path.join(dir, '.nemesis/suppressions.json'), 'utf8').includes('cccccccccccccccc'));
  const exp = await req(`/api/runs/${runs[0].id}/export/sarif`, { headers: { cookie } });
  assert.equal(JSON.parse(exp.body).version, '2.1.0');
});

test('CLI help, version, rules and unknown commands', () => {
  assert.match(cli(['--version']).stdout, /^\d+\.\d+\.\d+/);
  assert.match(cli(['help']).stdout, /Neural Evaluation, Monitoring & Exploitation Security Intelligence System/);
  assert.match(cli(['scan', '--help']).stdout, /consensus/);
  assert.match(cli(['rules']).stdout, /NMS-AI-042/);
  assert.equal(cli(['nope']).code, 2);
});

test('report writes every format from a saved run', () => {
  const d = tmpdir();
  fs.cpSync(FIXTURE, d, { recursive: true });
  cli(['scan', d, '--no-verify', '--include-tests', '--fail-on', 'none', '--quiet']);
  for (const ext of ['html', 'sarif', 'md', 'csv', 'xml', 'json']) {
    const out = path.join(d, `r.${ext}`);
    assert.equal(cli(['report', 'latest', '--path', d, '-o', out]).code, 0);
    assert.ok(fs.statSync(out).size > 100, ext);
  }
});

test('ci init and init write config files', () => {
  const d = tmpdir();
  assert.equal(cli(['ci', 'init'], { cwd: d }).code, 0);
  const wf = fs.readFileSync(path.join(d, '.github/workflows/nemesis.yml'), 'utf8');
  assert.ok(wf.includes(`aijacob/nemesis@v${pkg.version}\n`), 'the workflow names a release that exists');
  assert.match(wf, /security-events: write/);
  assert.equal(cli(['ci', 'init'], { cwd: d }).code, 2, 'refuses to overwrite');
  assert.equal(cli(['init'], { cwd: d }).code, 0);
  assert.ok(!('baseUrl' in JSON.parse(fs.readFileSync(path.join(d, '.nemesis.json'), 'utf8'))));
});

test('a mistyped option or severity stops the run instead of loosening the gate', () => {
  const d = tmpdir();
  const run = (...a) => cli(['scan', d, '--no-verify', ...a]);
  const typo = run('--fail-onn', 'low');
  assert.equal(typo.code, 2);
  assert.match(typo.stderr, /unknown option --fail-onn \(did you mean --fail-on\?\)/);
  assert.match(run('--failon', 'low').stderr, /did you mean --fail-on\?/);
  assert.equal(run('--no-verfy').code, 2);
  assert.match(run('--fail-on', 'hihg').stderr, /fail-on must be one of info, low, medium, high, critical or none, not "hihg"/);
  assert.equal(run('--fail-on').code, 2, '--fail-on without a value');
  assert.equal(cli(['scan', d, '--no-verify'], { env: { NEMESIS_FAIL_ON: 'hihg' } }).code, 2, 'environment');
  assert.equal(run('--fail-on', 'LOW').code, 0);
});

test('every option in the scan help is accepted', () => {
  const flags = [...new Set(SCAN.match(/--[a-z][a-z-]+/g))];
  assert.ok(flags.length > 12);
  for (const f of flags) assert.doesNotMatch(cli(['scan', '--help', f]).stderr, /unknown option/, f);
});
