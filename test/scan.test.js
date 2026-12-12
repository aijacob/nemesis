import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { scanRepo, scanText } from '../src/scan/engine.js';
import { RULES } from '../src/scan/rules/index.js';
import { loadConfig } from '../src/config.js';
import { redact } from '../src/util/redact.js';
import { FIXTURE, tmpdir, fake } from './helpers/util.js';

test('every rule has the required fields and a valid severity', () => {
  for (const r of RULES) {
    assert.match(r.id, /^NMS-[A-Z]+-\d{3}$/, r.id);
    assert.ok(r.title && r.pattern instanceof RegExp && Array.isArray(r.langs), r.id);
    assert.ok(['critical', 'high', 'medium', 'low', 'info'].includes(r.severity), r.id);
    assert.ok(r.confidence > 0 && r.confidence <= 1, r.id);
  }
  assert.ok(RULES.length >= 100, `expected 100+ rules, got ${RULES.length}`);
});

test('the fixture app triggers the expected rules', async () => {
  const cfg = { ...loadConfig(FIXTURE, {}), includeTests: true };
  const { findings } = await scanRepo(FIXTURE, cfg);
  const ids = new Set(findings.map((f) => `${f.ruleId}@${f.file}`));
  for (const want of [
    'NMS-INJ-001@src/server.js', // SQL injection
    'NMS-INJ-010@src/server.js', // command injection
    'NMS-INJ-030@src/server.js', // path traversal
    'NMS-WEB-004@src/server.js', // reflected XSS
    'NMS-WEB-010@src/server.js', // SSRF
    'NMS-AI-001@src/ai.js', // system prompt interpolation
    'NMS-AI-011@src/ai.js', // key exposed to the browser
    'NMS-AI-020@src/ai.js', // model output to eval
    'NMS-AI-040@mcp/server.ts', // MCP tool shell exec
    'NMS-AI-042@mcp/server.ts', // tool poisoning
    'NMS-WEB-050@src/jobs.py', // pickle / yaml
    'NMS-INJ-012@src/jobs.py', // shell=True
    'NMS-INJ-002@src/jobs.py', // f-string SQL
    'NMS-CI-001@.github/workflows/triage.yml', // workflow script injection
    'NMS-IAC-002@Dockerfile',
  ]) {
    assert.ok(ids.has(want), `missing ${want}`);
  }
});

test('parameterised query is not flagged', async () => {
  const cfg = { ...loadConfig(FIXTURE, {}), includeTests: true };
  const { findings } = await scanRepo(FIXTURE, cfg);
  const safeLine = fs.readFileSync(path.join(FIXTURE, 'src/server.js'), 'utf8').split('\n').findIndex((l) => l.includes("'SELECT * FROM users WHERE id = $1'")) + 1;
  assert.ok(safeLine > 0);
  assert.equal(findings.filter((f) => f.file === 'src/server.js' && f.line === safeLine).length, 0);
});

test('inline nemesis-ignore suppresses a specific rule', () => {
  const code = "// nemesis-ignore NMS-INJ-020\neval(userInput)\neval(other)\n";
  const f = scanText('a.js', code, 'js');
  assert.equal(f.filter((x) => x.line === 2).length, 0);
  assert.equal(f.filter((x) => x.line === 3 && x.ruleId === 'NMS-INJ-020').length, 1);
});

test('secrets are detected and redacted in the stored snippet', () => {
  const token = fake.github();
  const f = scanText('config.js', `const t = "${token}";\n`, 'js');
  const hit = f.find((x) => x.ruleId === 'NMS-SEC-002');
  assert.ok(hit, 'github token found');
  assert.ok(!hit.snippet.includes(token), 'snippet must not contain the token');
  assert.ok(!redact(`key=${fake.anthropic()}`).includes(fake.anthropic()));
  assert.ok(!redact(`aws ${fake.aws()}`).includes(fake.aws()));
});

test('high-entropy password is flagged, a placeholder is not', () => {
  const real = scanText('db.py', 'password = "q8Zr!vT2#mW9xL"\n', 'py');
  const placeholder = scanText('db.py', 'password = "your-password-here"\n', 'py');
  assert.ok(real.some((x) => x.ruleId === 'NMS-SEC-011'));
  assert.ok(!placeholder.some((x) => x.ruleId === 'NMS-SEC-011'));
});

test('walker skips node_modules, symlinks and binary files', async () => {
  const dir = tmpdir();
  fs.mkdirSync(path.join(dir, 'node_modules/x'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'node_modules/x/index.js'), 'eval(req.query.x)');
  fs.writeFileSync(path.join(dir, 'bin.dat'), Buffer.from([0, 1, 2, 3]));
  fs.writeFileSync(path.join(dir, 'app.js'), 'eval(req.query.x)\n');
  try {
    fs.symlinkSync('/etc', path.join(dir, 'link'));
  } catch {
    /* symlinks may be unavailable on Windows without privileges */
  }
  const { findings, stats } = await scanRepo(dir, loadConfig(dir, {}));
  assert.equal(stats.files, 1);
  assert.ok(findings.every((f) => f.file === 'app.js'));
});

test('fingerprints are stable across runs and line moves', () => {
  const a = scanText('x.js', 'eval(req.query.a)\n', 'js')[0];
  const b = scanText('x.js', '\n\n\neval(req.query.a)\n', 'js')[0];
  assert.equal(a.id, b.id);
  assert.notEqual(a.line, b.line);
});
