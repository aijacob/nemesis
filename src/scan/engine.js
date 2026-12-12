import crypto from 'node:crypto';
import { walk, readText } from '../util/fs.js';
import { redact, shannonEntropy } from '../util/redact.js';
import { rulesFor } from './rules/index.js';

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

export function scanText(rel, text, lang, { suppressed = new Set() } = {}) {
  const findings = [];
  const lines = text.split(/\r?\n/);
  let rules = rulesFor(lang);
  // Documentation produces noise; only secrets and hidden-instruction checks apply there.
  if (lang === 'markdown') rules = rules.filter((r) => r.secret || r.langs.includes('markdown'));
  for (const rule of rules) {
    if (rule.fileFilter && !rule.fileFilter.test(rel)) continue;
    if (rule.requiresFile && !rule.requiresFile.test(text)) continue;
    if (rule.requiresFileNot && rule.requiresFileNot.test(text)) continue;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.length > 4000) continue; // minified or generated
      const m = rule.pattern.exec(line);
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
  return findings;
}

export async function scanRepo(root, cfg, { files: onlyFiles, suppressed = new Set(), onProgress } = {}) {
  const findings = [];
  const stats = { files: 0, bytes: 0, languages: {} };
  const only = onlyFiles ? new Set(onlyFiles.map((f) => f.replace(/\\/g, '/'))) : null;
  for (const f of walk(root, { ignore: cfg.ignore || [], includeTests: cfg.includeTests })) {
    if (only && !only.has(f.rel)) continue;
    let text;
    try {
      text = readText(f.abs);
    } catch {
      continue;
    }
    if (text == null) continue;
    stats.files++;
    stats.bytes += f.size;
    if (f.lang) stats.languages[f.lang] = (stats.languages[f.lang] || 0) + 1;
    findings.push(...scanText(f.rel, text, f.lang, { suppressed }));
    if (onProgress && stats.files % 200 === 0) onProgress(stats.files);
  }
  // Same rule on the same line twice (e.g. two patterns) is one finding.
  const seen = new Set();
  const unique = findings.filter((x) => (seen.has(x.id) ? false : seen.add(x.id)));
  unique.sort((a, b) => sevNum(b.severity) - sevNum(a.severity) || a.file.localeCompare(b.file) || a.line - b.line);
  return { findings: unique, stats };
}

function sevNum(s) {
  return ['info', 'low', 'medium', 'high', 'critical'].indexOf(s);
}
