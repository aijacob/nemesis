import { test } from 'node:test';
import assert from 'node:assert/strict';
import { findHang } from '../src/regex/hang.js';
import { extractRegexes } from '../src/regex/extract.js';
import { scanText } from '../src/scan/engine.js';

const js = { js: true };
const degree = (source, flags = '', o = js) => findHang(source, flags, o)?.degree ?? 0;

test('patterns that multiply the work are found, and safe ones are left alone', () => {
  for (const p of ['(a+)+$', '^(a|a)*$', '(\\w|\\d)+!', '(x+x+)+y', '^(([a-z])+.)+[A-Z]([a-z])+$', '^(?:\\s*\\w+\\s*,?)+$', '(.*)*x', '(?:a?b?)*c', '^(\\d+|\\w+)*$', '^([a-zA-Z0-9])(([\\-.]|[_]+)?([a-zA-Z0-9]+))*(@){1}[a-z0-9]+$', '^\\s*(<\\?xml[^>]*>\\s*)?(<!--[^]*?-->\\s*)*<svg[\\s>]']) assert.equal(degree(p), Infinity, p);
  for (const p of ['^a+$', '^[a-z]+(?:-[a-z]+)*$', '^(?:[a-z0-9-]+\\.)+[a-z]{2,}$', '<[^<>]*>', '^(?:a|b)*$', '^"(?:[^"\\\\]|\\\\.)*"$', '\\.([a-z0-9]{2,5})$', '^\\d{4}-\\d\\d$', '[^"]*', '^(?=a*b)c', '^(a+)b\\1$', '^(?:ab)+c']) assert.equal(degree(p), 0, p);
});

test('slow growth is told apart from hanging', () => {
  assert.equal(degree('\\s+$'), 2);
  assert.equal(degree('<!\\[CDATA\\[([\\s\\S]*?)\\]\\]>'), 2);
  assert.equal(degree('"(?:[^"\\\\]|\\\\.)*"|\\/\\/[^\\n]*|\\/\\*[\\s\\S]*?\\*\\/'), 2);
  assert.equal(degree('a*a*a*b'), 3);
  // A limit stops the growth, so this must not look like the third power.
  assert.ok(degree('exec\\(["\'][^"\']{0,800}["\'][^)]{0,800}\\$\\{') <= 2);
});

test('a bad part late in a long pattern is still found', () => {
  // Each part before it is a little slow as well, and measuring those used to take up the whole allowance.
  const route = 'Route::(get|post|put|patch|delete|any|match|resource|apiResource)\\(\\s*(?:\\[[^\\]]*\\]\\s*,\\s*)?[\'"]([^\'"]*)[\'"]\\s*,\\s*([^;]*?)\\)\\s*((?:->\\s*\\w+\\([^;]*?\\)\\s*)*);';
  assert.equal(degree(route, 'gs'), Infinity);
});

test('much work is not taken for fast growth', () => {
  assert.equal(degree('(?:password|passwd|pwd)\\w*[^;\\n]{0,40}(?:md5|sha1)\\(', 'i'), 2);
  assert.equal(degree('@action\\([^)]*methods\\s*=\\s*\\[([^\\]]*)\\]'), 3);
});

test('what it reports really is slow in this engine', () => {
  const h = findHang('^(\\w+\\s?)*$', '', js);
  const run = (n) => {
    const t = process.hrtime.bigint();
    /^(\w+\s?)*$/.exec(h.prefix + h.pump.repeat(n) + h.suffix); // nemesis-ignore NMS-DOS-001
    return Number(process.hrtime.bigint() - t);
  };
  run(10);
  assert.ok(run(24) > run(14) * 20);
});

test('syntax of the other languages', () => {
  assert.equal(degree('^(\\w++)*$', '', {}), 0, 'possessive');
  assert.equal(degree('^(?>a+)+$', '', {}), 0, 'atomic');
  assert.equal(degree('(?P<n>a+)+$', '', {}), Infinity, 'named group');
  assert.equal(degree('(?i)(A+)+b', '', {}), Infinity, 'inline flag');
  assert.equal(degree('(a+)+$ # note', 'x', {}), Infinity, 'comments');
  assert.equal(degree('(a+)+$', '', { start: true }), Infinity);
  assert.equal(degree('\\s+x', '', { start: true }), 0, 're.match looks once');
  for (const p of ['(', ')', '[', 'a{2', '*', '(?<', '\\', '(?z)', '[a-z&&[^b]]*x']) assert.equal(findHang(p, '', {}), null, p);
});

test('a hostile pattern costs a fixed amount', () => {
  for (const p of ['('.repeat(4000), `${'(?:'.repeat(180)}a*${')*'.repeat(180)}`, 'a*'.repeat(2000), '(?=a*)'.repeat(800) + 'b', `${'('.repeat(30)}a${'{10})'.repeat(30)}b*c`, '((a{0,99999999}){0,9999999}){0,9999999}b', '(a{1,1000}){1,1000}'.repeat(100)]) {
    const t = Date.now();
    findHang(p, '', js);
    assert.ok(Date.now() - t < 5000, `${p.slice(0, 20)} took ${Date.now() - t} ms`);
  }
});

const sources = (text, lang) => extractRegexes(text, lang).map((r) => `${r.source}/${r.flags}`);
test('JavaScript patterns are told apart from divisions, comments and strings', () => {
  assert.deepEqual(sources('const a = b / c / d; // /n+/\nconst r = /(x+)+y/g; if (/z+\\/[/]/i.test(s)) return /w+x/.test(s);\n/* /c+/ */ const u = "/s+/"; f(a)/2/x+1;', 'js'), ['(x+)+y/', 'z+\\/[/]/i', 'w+x/']);
  assert.deepEqual(sources('new RegExp("(a+)+$", "i"); new RegExp(`c+${d}`); new RegExp(String.raw`\\d+x`); new RegExp("a+" + b); `${a / b} ${/q+x/.source}`', 'ts'), ['(a+)+$/i', '\\d+x/', 'q+x/']);
});

test('patterns in Python, Java, Kotlin, PHP, C# and Ruby', () => {
  assert.deepEqual(sources('x = re.compile(r"(a+)+$", re.I)\nre.sub(r"a*" "b+", "", t)\n# re.compile("c+")\nre.search(f"a{b}+", s)\nre.compile("\\\\d+", re.M | re.S)', 'py'), ['(a+)+$/i', 'a*b+/', '\\d+/ms']);
  assert.deepEqual(sources('Pattern.compile("^(\\\\w+\\\\s?)*$", Pattern.CASE_INSENSITIVE); s.replaceAll("\\\\s+$", ""); Pattern.compile("a+" + x);', 'java'), ['^(\\w+\\s?)*$/i', '\\s+$/']);
  assert.deepEqual(sources('Regex("(\\\\d+)*x", RegexOption.IGNORE_CASE); Regex("""^\\s*(a+)+$"""); Regex("a$b+")', 'kotlin'), ['(\\d+)*x/i', '^\\s*(a+)+$/']);
  assert.deepEqual(sources("preg_match('/^(\\w+)+$/i', $s); preg_replace(\"#a+b#\", '', $s); preg_match(\"/$x+/\", $s);", 'php'), ['^(\\w+)+$/i', 'a+b/']);
  assert.deepEqual(sources('new Regex(@"^(\\d+)+$", RegexOptions.IgnoreCase); Regex.IsMatch(input, "a+b+"); new Regex("a+", RegexOptions.NonBacktracking);', 'cs'), ['^(\\d+)+$/i', 'a+b+/']);
  assert.deepEqual(sources('x =~ /^(\\w+)+$/i\ny = a / b / c\ns.gsub(/a+b/, "")\nz = (a / 2) / 3', 'rb'), ['^(\\w+)+$/im', 'a+b/m']);
  assert.deepEqual(extractRegexes('regexp.MustCompile("(a+)+$")', 'go'), []);
});

test('hostile source files are read in one pass', () => {
  for (const [lang, bits] of [['js', ['/', '/[', '`${', '=/(a', 'RegExp("']], ['py', ['re.compile("', 're.compile("a" ', 're.compile(r"""']], ['kotlin', ['Regex("""', 'Regex("a",']], ['rb', ['=~ /[', '=~ /a']], ['cs', ['new Regex(@"']]]) {
    for (const b of bits) {
      const t = Date.now();
      extractRegexes(b.repeat(Math.floor(500000 / b.length)), lang);
      assert.ok(Date.now() - t < 5000, `${lang} ${b} took ${Date.now() - t} ms`);
    }
  }
});

test('findings carry the text, can be ignored inline and are grouped when they are minor', () => {
  const bad = "const ok = s => /^(\\w+\\s?)*$/.test(s);\n";
  const [f] = scanText('a.js', bad, 'js').filter((x) => x.ruleId === 'NMS-DOS-001');
  assert.equal(f.severity, 'high');
  assert.equal(f.line, 1);
  assert.match(f.verification.explanation, /times "/);
  assert.equal(scanText('a.js', `// nemesis-ignore NMS-DOS-001\n${bad}`, 'js').length, 0);
  assert.equal(scanText('a.js', bad, 'js', { suppressed: new Set([f.id]) }).length, 0);
  const minor = scanText('b.js', 'a.replace(/\\s+$/, "");\nb.replace(/\\/+$/, "");\nc.replace(/=+$/, "");\n', 'js').filter((x) => x.ruleId === 'NMS-DOS-003');
  assert.equal(minor.length, 1);
  assert.match(minor[0].verification.explanation, /lines 2, 3/);
  assert.equal(scanText('a.go', 'regexp.MustCompile("(a+)+$")\n', 'go').filter((x) => x.ruleId.startsWith('NMS-DOS')).length, 0);
});
