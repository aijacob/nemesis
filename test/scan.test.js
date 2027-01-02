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
    assert.ok(r.title && Array.isArray(r.langs), r.id);
    // A rule matches lines, or belongs to an audit, data-flow or measured check that explains itself.
    if (r.audit || r.flow || r.measured) assert.ok(r.why.length > 30 && r.fix.length > 15, r.id);
    else assert.ok(r.pattern instanceof RegExp, r.id);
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
    'NMS-WEB-070@src/support.go', // SVG check by exact string
    'NMS-WEB-071@src/support.go', // regex HTML sanitizer
    'NMS-WEB-072@src/support.go', // LIKE wildcards
    'NMS-WEB-073@src/support.go', // MAX()+1 numbering
    'NMS-WEB-074@src/support.go', // Reply-To as identity
    'NMS-WEB-076@src/support.go', // IdP error text forwarded
    'NMS-WEB-077@src/support.go', // bot token in URL
    'NMS-WEB-078@src/support.go', // leftmost X-Forwarded-For
    'NMS-WEB-079@src/support.go', // nil user in a handler
    'NMS-WEB-080@src/support.go', // token read then deleted
    'NMS-WEB-075@src/login.js', // URL text on the page
    'NMS-AI-032@src/login.js', // chat user can rewrite identity fields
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

test('searching text with a regex is not running a command', () => {
  const quiet = [
    'const m = /charset=([\\w-]+)/i.exec(input.text);',
    'const m = /[/"]a\\/b/.exec(body);',
    'const WORD = /\\w+/g; let m; while ((m = WORD.exec(data)) !== null) use(m);',
    'const at = new RegExp(`^${name}$`, "i").exec(params.id);',
    'const rules = { date: /\\d+/ }; const m = rules.date.exec(result.text);',
    'export const f = (lineRe, input) => lineRe.exec(input);',
    'class Page { exec(data) { return data; } draw(data) { this.exec(data, 1); } }'.replace('{ exec', '{\nexec'),
  ];
  for (const code of quiet) assert.deepEqual(scanText('a.js', code, 'js').map((f) => f.ruleId), [], code);
});

test('real shell calls are still found, also next to a regex', () => {
  const loud = [
    'exec(`ping ${host}`);',
    'cp.exec(input);',
    'exec(req.query.cmd);',
    'require("child_process").exec(body.cmd);',
    'const re = /a/; if (re.exec(input)) exec(input);',
    'exec("grep " + req.query.regex);',
    'exec(completion.text);',
    'import cp from "child_process"; class A {\nexec(data) { cp.exec(data); }\nrun(data) { this.exec(data); } }',
  ];
  for (const code of loud) assert.ok(scanText('a.js', code, 'js').some((f) => ['NMS-INJ-010', 'NMS-AI-020'].includes(f.ruleId)), code);
});

test('Map.get and fetch.get with a template are not SQL', () => {
  const sql = (code) => scanText('a.js', code, 'js').some((f) => f.ruleId === 'NMS-INJ-001');
  for (const code of ['cache.get(`${id}|${lang}`)', 'await gh.get(`/repos/${name}/issues`)', 'files.all(`${dir}/*.js`)']) assert.ok(!sql(code), code);
  for (const code of ['db.get(`SELECT * FROM users WHERE id = ${id}`)', 'db.query(`${base} LIMIT ${n}`)', 'db.all("SELECT * FROM t WHERE id = " + id)', 'db.run(`delete from t where id=${id}`)']) assert.ok(sql(code), code);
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
  // The link is never followed. That it leaves the repository is reported.
  assert.ok(findings.every((f) => f.file === 'app.js' || (f.file === 'link' && f.ruleId === 'NMS-AGT-030')));
});

test('fingerprints are stable across runs and line moves', () => {
  const a = scanText('x.js', 'eval(req.query.a)\n', 'js')[0];
  const b = scanText('x.js', '\n\n\neval(req.query.a)\n', 'js')[0];
  assert.equal(a.id, b.id);
  assert.notEqual(a.line, b.line);
});

test('the safe versions of the trust and identity patterns stay quiet', () => {
  const safe = [
    ['go', 'mt, _, _ := mime.ParseMediaType(ct); if mt == "image/svg+xml" {', 'NMS-WEB-070'],
    ['js', 'const clean = DOMPurify.sanitize(html.replace(/<script/gi, ""))', 'NMS-WEB-071'],
    ['go', 'like := "%" + escapeLike(q) + "%"', 'NMS-WEB-072'],
    ['go', '// numbers used to come from MAX(number)+1', 'NMS-WEB-073'],
    ['go', 'h.Set("Reply-To", addr)', 'NMS-WEB-074'],
    ['go', 'res, err := db.Exec(`DELETE FROM portal_tokens WHERE id = ?`, h)\nif n, _ := res.RowsAffected(); n != 1 {', 'NMS-WEB-080'],
  ];
  for (const [lang, code, rule] of safe) {
    const hits = scanText(`a.${lang}`, code, lang).filter((f) => f.ruleId === rule);
    assert.equal(hits.length, 0, `${rule} fired on: ${code}`);
  }
});

test('one enormous line or thousands of blank ones cannot stall a scan', () => {
  const shapes = {
    'one long word': `exec('ls');\nconst a = "${'a'.repeat(400_000)}";\n`,
    'one long run of spaces': `exec('ls');\n${' '.repeat(300_000)}x\n`,
    'blank lines': `exec('ls');\n${'\n'.repeat(200_000)}x\n`,
    'nested calls': `exec('ls');\n${'x('.repeat(1_900)}\n`,
  };
  for (const [name, text] of Object.entries(shapes)) {
    const start = Date.now();
    scanText('src/a.js', text, 'js');
    assert.ok(Date.now() - start < 3000, `${name} took ${Date.now() - start} ms`);
  }
});
