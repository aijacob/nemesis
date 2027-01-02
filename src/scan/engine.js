import crypto from 'node:crypto';
import { walk, walkLinks, readText } from '../util/fs.js';
import { redact, shannonEntropy } from '../util/redact.js';
import { rulesFor } from './rules/index.js';
import { AUDITS } from './rules/audits.js';
import { analyzeFile, connect, followsFlow, RULE_BY_KIND } from './flow.js';
import { auditWorkflow, isPipelineFile, auditDependabot, isDependabotFile } from '../audit/workflow.js';
import { extractRegexes, hasRegexes } from '../regex/extract.js';
import { findHang } from '../regex/hang.js';
import { REGEX_RULES } from './rules/regex.js';
import { auditWorkspaceFile, isWorkspaceFile, auditLink } from '../audit/workspace.js';
import { auditDeploy, readsDeploy } from '../audit/deploy.js';
import { auditRuntime } from '../audit/runtime.js';
import { auditMigrations, isMigration } from '../audit/migrations.js';
import { auditBoundary, CHECKS_SENDER, KEY_ENDS_LATER } from '../audit/boundary.js';

// Longer lines are minified or generated. They are skipped everywhere, because a pattern that is fine on
// ordinary code can take minutes on one enormous line, and a repository could use that to stall a scan.
const MAX_LINE = 4000;

const MAX_FLOW_FILES = 8000;

const INLINE_IGNORE = /nemesis-ignore(?:\s+(NMS-[A-Z]+-\d+(?:\s*,\s*NMS-[A-Z]+-\d+)*))?/;

export function fingerprint(ruleId, file, lineText) {
  const norm = String(lineText || '').replace(/\s+/g, ' ').trim();
  return crypto.createHash('sha256').update(`${ruleId}\0${file}\0${norm}`).digest('hex').slice(0, 16);
}

function ignoredInline(lines, idx, ruleId) {
  for (const j of [idx, idx - 1]) {
    if (j < 0) continue;
    const m = lines[j].match(INLINE_IGNORE);
    if (m && (!m[1] || m[1].split(/\s*,\s*/).includes(ruleId))) return true;
  }
  return false;
}

// In JavaScript a regex has an exec method that searches text, child_process has one that runs a command. The
// receiver decides: a regex literal, a name this file sets to a regex, or a name that says it is one.
const LITERAL_EXEC = /(\/(?![*/])(?:[^/\\[]|\\.|\[(?:[^\]\\]|\\.)*\])+\/[dgimsuvy]*\s*\.\s*)exec(?=\s*\()/g;
const CTOR_EXEC = /(\bRegExp\s*\((?:[^()]|\([^()]*\))*\)\s*\.\s*)exec(?=\s*\()/g;
const NAMED_EXEC = /([\w$]+)(\s*(?:\[[^\]]*\])?\s*\??\.\s*)exec(?=\s*\()/g;
const EXEC_DEFINED = /^(\s*(?:export\s+|async\s+|static\s+|function\s+)*)exec(?=\s*\([^()]*\)\s*\{)/;
const REGEX_NAME = /^(?:re|rx|regexp?|pattern)$|(?:Re|Rx|Regexp?|RegExp|Pattern|_re|_rx|_regexp?|_pattern|_RE|_RX|REGEXP?|PATTERN)$/;
const REGEX_SET = /([\w$]+)\s*[:=]\s*(?:\/(?![/*])|(?:new\s+)?RegExp\s*\()/g;

export function maskRegexExec(line, names = new Set()) {
  if (!line.includes('exec')) return line;
  return line
    .replace(EXEC_DEFINED, '$1srch')
    .replace(LITERAL_EXEC, '$1srch')
    .replace(CTOR_EXEC, '$1srch')
    .replace(NAMED_EXEC, (all, name, dot) => (names.has(name) || REGEX_NAME.test(name) ? `${name}${dot}srch` : all));
}

export function scanText(rel, text, lang, { suppressed = new Set(), hangs = hangFinder() } = {}) {
  const findings = [];
  const lines = text.split(/\r?\n/);
  let rules = rulesFor(lang);
  // Documentation produces noise; only secrets and hidden-instruction checks apply there.
  if (lang === 'markdown') rules = rules.filter((r) => r.secret || r.langs.includes('markdown'));
  // Files with a structure are read as one. The line patterns for them are only a fallback.
  const audited = auditFile(rel, text, lang);
  if (audited?.pipeline) rules = rules.filter((r) => !r.pipeline);
  if (audited?.deploy) rules = rules.filter((r) => !r.deploy);
  const readable = lines.filter((l) => l.length <= MAX_LINE && l.trim());
  const body = readable.join('\n');
  let masked;
  if ((lang === 'js' || lang === 'ts') && text.includes('exec')) {
    const names = new Set(readable.flatMap((l) => [...l.matchAll(REGEX_SET)].map((m) => m[1])));
    // `this.exec()` in a class that defines its own exec, in a file that never touches a shell.
    if (readable.some((l) => /^\s*(?:async\s+)?exec\s*\([^)]*\)\s*\{/.test(l)) && !/child_process|execa|shelljs|zx\b/.test(body)) names.add('this');
    masked = lines.map((l) => (l.length > MAX_LINE ? l : maskRegexExec(l, names)));
  }
  for (const rule of rules) {
    if (rule.fileFilter && !rule.fileFilter.test(rel)) continue;
    if (rule.requiresFile && !rule.requiresFile.test(body)) continue;
    // One look at the whole file is enough to rule out most credential formats.
    if (rule.quick && ((rule.hint && !text.includes(rule.hint)) || !rule.pattern.test(body))) continue;
    if (rule.requiresFileNot && rule.requiresFileNot.test(body)) continue;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.length > MAX_LINE) continue;
      const m = rule.pattern.exec(masked && rule.runsCode ? masked[i] : line);
      rule.pattern.lastIndex = 0;
      if (!m) continue;
      if (rule.notIf && rule.notIf.test(line)) continue;
      if (rule.entropy) {
        const quoted = [...m[0].matchAll(/["']([^"'\s]{8,})["']/g)];
        const val = quoted.length ? quoted[quoted.length - 1][1] : '';
        if (shannonEntropy(val) < rule.entropy) continue;
      }
      if (rule.requiresNear) {
        const lo = Math.max(0, i - rule.requiresNear.lines);
        const hi = Math.min(lines.length, i + rule.requiresNear.lines + 1);
        if (!rule.requiresNear.re.test(lines.slice(lo, hi).join('\n'))) continue;
      }
      if (rule.notNear) {
        const lo = Math.max(0, i - rule.notNear.lines);
        const hi = Math.min(lines.length, i + rule.notNear.lines + 1);
        if (rule.notNear.re.test(lines.slice(lo, hi).join('\n'))) continue;
      }
      if (ignoredInline(lines, i, rule.id)) continue;
      const fp = fingerprint(rule.id, rel, line);
      if (suppressed.has(fp)) continue;
      findings.push({
        id: fp,
        ruleId: rule.id,
        title: rule.title,
        severity: rule.severity,
        category: rule.category,
        cwe: rule.cwe,
        owasp: rule.owasp,
        file: rel,
        line: i + 1,
        column: m.index + 1,
        snippet: redact(line.trim()).slice(0, 300),
        confidence: rule.confidence,
        source: 'pattern',
        status: 'unverified',
      });
      if (rule.once) break;
    }
  }
  if (hasRegexes(lang)) findings.push(...slowRegexes(rel, text, lang, lines, hangs).filter((f) => !suppressed.has(f.id)));
  if (!audited?.results.length) return findings;
  const extra = audited.results.map((r) => auditFinding(rel, r, lines)).filter((f) => f && !suppressed.has(f.id) && !ignoredInline(lines, f.line - 1, f.ruleId));
  const taken = new Set(extra.map((f) => f.line));
  return [...findings.filter((f) => !(taken.has(f.line) && OVERLAPS.has(f.ruleId))), ...extra];
}

// Measuring one pattern takes a few milliseconds. The same one is measured once, and a project full of them stops at a
// total that takes about half a minute.
const ALL_STEPS = 2e9;
export function hangFinder() {
  const known = new Map();
  const meter = { left: ALL_STEPS };
  const find = (r) => {
    const k = [r.source, r.flags, r.js, r.start, r.whole].join('\0');
    if (!known.has(k)) known.set(k, findHang(r.source, r.flags, { js: r.js, start: r.start, whole: r.whole, meter }));
    return known.get(k);
  };
  find.meter = meter;
  return find;
}

function slowRegexes(rel, text, lang, lines, hangs) {
  const out = [];
  const slow = [];
  const starts = [0];
  for (let z = text.indexOf('\n'); z >= 0; z = text.indexOf('\n', z + 1)) starts.push(z + 1);
  let n = 0;
  for (const r of extractRegexes(text, lang).sort((a, b) => a.index - b.index)) {
    while (n + 1 < starts.length && starts[n + 1] <= r.index) n++;
    const line = lines[n] || '';
    if (line.length > MAX_LINE) continue;
    const h = hangs(r);
    if (!h) continue;
    const rule = h.degree === Infinity ? REGEX_RULES.exponential : h.degree > 2 ? REGEX_RULES.steep : REGEX_RULES.slow;
    if (ignoredInline(lines, n, rule.id)) continue;
    const f = regexFinding(rel, rule, r, h, line, n + 1, r.index - starts[n] + 1);
    if (rule === REGEX_RULES.slow) slow.push(f);
    else out.push(f);
  }
  // These are common and only matter for long text, so a file gets one entry that names the lines.
  if (slow.length) {
    const others = [...new Set(slow.slice(1).map((f) => f.line))].filter((l) => l !== slow[0].line);
    if (others.length) slow[0].verification.explanation += ` The same goes for line${others.length > 1 ? 's' : ''} ${others.slice(0, 12).join(', ')}${others.length > 12 ? ` and ${others.length - 12} more` : ''}.`;
    out.push(slow[0]);
  }
  return out;
}

function regexFinding(rel, rule, r, h, line, at, column) {
  const quote = (s) => JSON.stringify(s.length > 40 ? `${s.slice(0, 40)}...` : s).replace(/`/g, "'");
  const attack = [h.prefix && quote(h.prefix), `${h.repeats} times ${quote(h.pump)}`, h.suffix && quote(h.suffix)].filter(Boolean).join(', then ');
  const size = h.degree === Infinity ? `Measured on ${attack}: ${h.length} characters already take over 400,000 steps, and every further repeat multiplies that by about ${h.factor.toFixed(1)}.` : `Measured on text such as ${attack}: twice the text takes ${h.degree > 2 ? 'eight times as long or more' : 'four times as long'}.`;
  return {
    id: fingerprint(rule.id, rel, `${r.source}/${r.flags}`), ruleId: rule.id, title: rule.title, severity: rule.severity, category: 'denial-of-service', cwe: rule.cwe, owasp: rule.owasp,
    file: rel, line: at, column, snippet: redact(line.trim()).slice(0, 300), confidence: rule.confidence, source: 'regex', status: 'unverified',
    verification: { explanation: redact(`${size} ${rule.why}`), fix: rule.fix },
  };
}

// Line patterns that say less than an audit result on the same line.
const OVERLAPS = new Set(['NMS-AI-031', 'NMS-AI-042', 'NMS-AI-043', 'NMS-IAC-002', 'NMS-AI-010', 'NMS-AI-070']);

function auditFile(rel, text, lang) {
  if (isPipelineFile(rel)) {
    const results = auditWorkflow(rel, text);
    return results && { pipeline: true, results };
  }
  if (isDependabotFile(rel)) return { results: auditDependabot(text) || [] };
  const results = [...(isWorkspaceFile(rel) ? auditWorkspaceFile(rel, text) : []), ...auditDeploy(rel, text), ...auditRuntime(rel, lang, text), ...auditBoundary(rel, lang, text)];
  return { deploy: readsDeploy(rel, text), results };
}

function auditFinding(rel, r, lines = []) {
  const rule = AUDITS[r.check];
  const line = lines[r.line - 1] || '';
  return {
    id: fingerprint(rule.id, rel, line.trim() ? line : `${r.check} ${r.detail}`),
    ruleId: rule.id,
    title: rule.title,
    severity: r.severity,
    category: { CI: 'ci', WEB: 'web', IAC: 'infrastructure', RUN: 'reliability', MIG: 'migrations' }[rule.id.split('-')[1]] || 'agent',
    cwe: rule.cwe,
    owasp: rule.owasp,
    file: rel,
    line: r.line,
    column: 1,
    snippet: redact(line.trim()).slice(0, 300),
    confidence: rule.confidence,
    source: 'audit',
    status: 'unverified',
    verification: { explanation: redact(`${r.detail} ${rule.why}`), fix: rule.fix },
  };
}

export async function scanRepo(root, cfg, { files: onlyFiles, suppressed = new Set(), onProgress } = {}) {
  const findings = [];
  const stats = { files: 0, bytes: 0, languages: {} };
  const hangs = hangFinder();
  const only = onlyFiles ? new Set(onlyFiles.map((f) => f.replace(/\\/g, '/'))) : null;
  const flows = [];
  const migrations = [];
  // What one file leaves open, another may settle: a sender check in a helper, a later migration, the schema itself.
  const settled = { sender: false, keys: false, schema: false };
  for (const f of walk(root, { ignore: cfg.ignore || [], includeTests: cfg.includeTests })) {
    // A changed helper can open a hole in a file that did not change, so data flow always reads the whole project.
    const skip = only && !only.has(f.rel);
    const isSchema = /\.(?:sql|prisma)$/.test(f.rel);
    if (skip && !followsFlow(f.lang) && !isSchema && !isMigration(f.rel)) continue;
    let text;
    try {
      text = readText(f.abs);
    } catch {
      continue;
    }
    if (text == null) continue;
    if (cfg.flow !== false && followsFlow(f.lang) && flows.length < MAX_FLOW_FILES) flows.push(analyzeFile(f.rel, text, f.lang));
    // Which migrations are the newest can only be told from all of them.
    if (isMigration(f.rel)) migrations.push({ path: f.rel, text });
    if (f.lang !== 'markdown') {
      settled.sender ||= CHECKS_SENDER.test(text);
      settled.keys ||= KEY_ENDS_LATER.test(text);
      settled.schema ||= f.rel.endsWith('.prisma');
    }
    if (skip) continue;
    stats.files++;
    stats.bytes += f.size;
    if (f.lang) stats.languages[f.lang] = (stats.languages[f.lang] || 0) + 1;
    findings.push(...scanText(f.rel, text, f.lang, { suppressed, hangs }));
    if (onProgress && stats.files % 200 === 0) onProgress(stats.files);
  }
  if (hangs.meter.left <= 0) stats.regexLimit = true;
  addFlows(findings, connect(flows), new Map(flows.map((f) => [f.rel, f.lines])), { only, suppressed });
  for (const r of auditMigrations(migrations)) {
    if (only && !only.has(r.path)) continue;
    const lines = migrations.find((m) => m.path === r.path).text.split(/\r?\n/);
    const f = auditFinding(r.path, r, lines);
    if (!suppressed.has(f.id) && !ignoredInline(lines, r.line - 1, f.ruleId)) findings.push(f);
  }
  for (const l of walkLinks(root, { ignore: cfg.ignore || [] })) {
    if (only && !only.has(l.rel)) continue;
    const r = auditLink(l.rel, l.target, l.resolved);
    const f = r && auditFinding(l.rel, r);
    if (f && !suppressed.has(f.id)) findings.push(f);
  }
  // Same rule on the same line twice (e.g. two patterns) is one finding.
  const seen = new Set();
  const open = findings.filter((x) => !(x.ruleId === 'NMS-WEB-085' && settled.sender) && !(x.ruleId === 'NMS-WEB-086' && (settled.keys || (settled.schema && !x.file.endsWith('.prisma')))));
  const unique = open.filter((x) => (seen.has(x.id) ? false : seen.add(x.id)));
  unique.sort((a, b) => sevNum(b.severity) - sevNum(a.severity) || a.file.localeCompare(b.file) || a.line - b.line);
  return { findings: unique, stats };
}

// Which line patterns describe the same problem as a flow. The flow then becomes their evidence instead of a second entry.
const SAME_PROBLEM = {
  sql: /^NMS-(?:INJ-00[1-5]|WEB-072)$/, command: /^NMS-(?:INJ-01\d|AI-040)$/, code: /^NMS-INJ-02\d$/, path: /^NMS-(?:INJ-03\d|AI-041)$/,
  ssrf: /^NMS-WEB-01\d$/, redirect: /^NMS-WEB-020$/, html: /^NMS-WEB-00\d$/, deserialize: /^NMS-WEB-05[01]$/, template: /^NMS-INJ-04\d$/,
};

function addFlows(findings, hits, linesOf, { only, suppressed }) {
  for (const h of hits) {
    if (only && !h.steps.some((s) => only.has(s.file)) && !only.has(h.file)) continue;
    const rule = RULE_BY_KIND.get(h.kind);
    const lines = linesOf.get(h.file) || [];
    if (ignoredInline(lines, h.line - 1, rule.id)) continue;
    const trace = h.steps.map((s) => ({ file: s.file, line: s.line, code: redact((linesOf.get(s.file)?.[s.line - 1] || '').trim()).slice(0, 160) }));
    const where = [...new Set(h.steps.map((s) => s.file))].length > 1 ? `${h.steps[0].file}:${h.steps[0].line}` : `line ${h.steps[0].line}`;
    const explanation = `\`${h.source}\` enters at ${where} and arrives here${trace.length > 2 ? ` after ${trace.length - 1} steps` : ''} without a check that fits. ${rule.why}`;
    const same = findings.find((f) => f.file === h.file && f.line === h.line && SAME_PROBLEM[h.kind].test(f.ruleId));
    if (same) {
      Object.assign(same, { confidence: 0.9, trace, verification: { explanation, fix: rule.fix } });
      continue;
    }
    const line = lines[h.line - 1] || '';
    const id = fingerprint(rule.id, h.file, line);
    // Accepting the pattern finding on this line accepts the flow that explains it.
    if (suppressed.has(id)) continue;
    findings.push({
      id, ruleId: rule.id, title: rule.title, severity: rule.severity, category: 'data-flow', cwe: rule.cwe, owasp: rule.owasp,
      file: h.file, line: h.line, column: 1, snippet: redact(line.trim()).slice(0, 300), confidence: rule.confidence, source: 'flow', status: 'unverified',
      trace, verification: { explanation, fix: rule.fix },
    });
  }
}

function sevNum(s) {
  return ['info', 'low', 'medium', 'high', 'critical'].indexOf(s);
}
