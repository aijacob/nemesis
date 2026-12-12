import { toSarif } from './sarif.js';
import { THEME_CSS, esc } from './theme.js';
import { LOGO_SVG, FAVICON_DATA_URI } from './brand.js';
import { c, sevColor, sevRank } from '../util/log.js';
import pkg from '../version.js';

const KIND_TITLE = { scan: 'Code security scan', deps: 'Dependency audit', redteam: 'AI red-team run', mcp: 'MCP configuration audit' };

export function visible(findings, { includeFalsePositives = false } = {}) {
  return (findings || []).filter((f) => includeFalsePositives || f.status !== 'false_positive');
}

export function render(run, format) {
  switch (format) {
    case 'json':
      return JSON.stringify(run, null, 2);
    case 'sarif':
      return JSON.stringify(toSarif(run), null, 2);
    case 'markdown':
    case 'md':
      return toMarkdown(run);
    case 'html':
      return toHtml(run);
    case 'junit':
      return toJunit(run);
    case 'csv':
      return toCsv(run);
    case 'text':
    case undefined:
      return toText(run);
    default:
      throw new Error(`unknown format "${format}" (text, json, sarif, markdown, html, junit, csv)`);
  }
}

export function toText(run) {
  const list = visible(run.findings);
  const out = [];
  out.push('');
  out.push(c.bold(`N.E.M.E.S.I.S. · ${KIND_TITLE[run.kind] || run.kind}`) + c.gray(`  ${run.target || ''}`));
  if (run.model) out.push(c.gray(`model: ${run.model}`));
  out.push('');
  if (!list.length) {
    out.push(c.green('  No findings.'));
  }
  for (const f of list) {
    const sev = sevColor(f.severity)(f.severity.toUpperCase().padEnd(8));
    const st = f.status === 'confirmed' ? c.red('confirmed') : f.status === 'disputed' ? c.yellow('disputed') : c.gray(f.status.replace('_', ' '));
    out.push(`  ${sev} ${c.bold(f.title)}  ${st}`);
    out.push(`  ${' '.repeat(8)} ${c.cyan(`${f.file}${f.line ? `:${f.line}` : ''}`)} ${c.gray(`${f.ruleId} · ${f.id}`)}`);
    if (f.verification?.explanation) out.push(`  ${' '.repeat(8)} ${c.gray(wrapText(f.verification.explanation, 96, 11))}`);
    out.push('');
  }
  const s = run.summary || {};
  out.push(
    c.bold('  Summary  ') +
      ['critical', 'high', 'medium', 'low', 'info'].map((k) => sevColor(k)(`${s[k] || 0} ${k}`)).join(c.gray(' · ')) +
      (s.confirmed !== undefined ? c.gray(`   ${s.confirmed || 0} confirmed, ${s.false_positive || 0} false positive, ${s.disputed || 0} disputed, ${s.unverified || 0} unverified`) : '')
  );
  if (run.notes?.length) for (const n of run.notes) out.push(c.yellow(`  ! ${n}`));
  out.push('');
  return out.join('\n');
}

function wrapText(s, width, indent) {
  const words = String(s).split(/\s+/);
  const lines = [];
  let cur = '';
  for (const w of words) {
    if ((cur + ' ' + w).trim().length > width) {
      lines.push(cur.trim());
      cur = w;
    } else cur += ' ' + w;
  }
  if (cur.trim()) lines.push(cur.trim());
  return lines.join('\n' + ' '.repeat(indent));
}

export function toMarkdown(run, { max = 50 } = {}) {
  const list = visible(run.findings);
  const s = run.summary || {};
  const lines = [];
  lines.push(`## N.E.M.E.S.I.S. ${KIND_TITLE[run.kind] || run.kind}`);
  lines.push('');
  lines.push(`| Critical | High | Medium | Low | Info |`);
  lines.push(`|---:|---:|---:|---:|---:|`);
  lines.push(`| ${s.critical || 0} | ${s.high || 0} | ${s.medium || 0} | ${s.low || 0} | ${s.info || 0} |`);
  lines.push('');
  if (s.confirmed !== undefined) lines.push(`Verified by ${run.model || 'pattern scanner only'}: **${s.confirmed || 0} confirmed**, ${s.false_positive || 0} false positives removed, ${s.disputed || 0} disputed, ${s.unverified || 0} not verified.`, '');
  if (!list.length) lines.push('No findings. ✅');
  else {
    lines.push('| Severity | Finding | Location | Status |');
    lines.push('|---|---|---|---|');
    for (const f of list.slice(0, max)) {
      lines.push(`| ${f.severity} | ${mdEsc(f.title)}${f.cwe ? ` (${f.cwe})` : ''} | \`${mdEsc(f.file)}${f.line ? `:${f.line}` : ''}\` | ${f.status.replace('_', ' ')} |`);
    }
    if (list.length > max) lines.push('', `…and ${list.length - max} more. Full results in the SARIF upload or the HTML report.`);
    const top = list.filter((f) => f.status === 'confirmed' && f.verification?.explanation).slice(0, 5);
    if (top.length) {
      lines.push('', '<details><summary>Details for confirmed findings</summary>', '');
      for (const f of top) {
        lines.push(`**${mdEsc(f.title)}** \`${mdEsc(f.file)}:${f.line}\``, '');
        lines.push(mdEsc(f.verification.explanation), '');
        if (f.verification.fix) lines.push(`Fix: ${mdEsc(f.verification.fix)}`, '');
      }
      lines.push('</details>');
    }
  }
  lines.push('', `<sub>N.E.M.E.S.I.S. ${pkg.version} · zero telemetry · <code>nemesis fix ${list[0]?.id || '&lt;id&gt;'}</code> opens a fix PR</sub>`);
  return lines.join('\n');
}

function mdEsc(s) {
  return String(s ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').replace(/</g, '&lt;');
}

export function toHtml(run) {
  const list = visible(run.findings).sort((a, b) => sevRank(b.severity) - sevRank(a.severity));
  const s = run.summary || {};
  const rows = list
    .map((f) => {
      const v = f.verification || {};
      return `<div class="row"><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span><details><summary><h3>${esc(f.title)}</h3><div class="loc">${esc(f.file)}${f.line ? `:${f.line}` : ''} · ${esc(f.ruleId)}${f.cwe ? ` · ${esc(f.cwe)}` : ''}</div></summary><div class="body">${
        v.explanation ? `<p>${esc(v.explanation)}</p>` : ''
      }${v.exploit?.scenario ? `<span class="k">Exploit</span><p>${esc(v.exploit.scenario)}</p>` : ''}${v.exploit?.payload ? `<pre class="snip">${esc(v.exploit.payload)}</pre>` : ''}${v.fix ? `<span class="k">Fix</span><p>${esc(v.fix)}</p>` : ''}${
        v.consensus ? `<span class="k">Second opinion</span><p>${esc(v.consensus.refuted ? 'Disputed: ' : 'Upheld: ')}${esc(v.consensus.reason)}</p>` : ''
      }${f.snippet ? `<span class="k">Code</span><pre class="snip">${esc(f.snippet)}</pre>` : ''}${f.details ? `<span class="k">Details</span><pre class="snip">${esc(f.details)}</pre>` : ''}<span class="k">Fingerprint</span><code>${esc(f.id)}</code></div></details><span class="st ${esc(f.status)}">${esc(f.status.replace('_', ' '))}</span></div>`;
    })
    .join('');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>NEMESIS Report</title><link rel="icon" href="${FAVICON_DATA_URI}"><style>${THEME_CSS}</style></head><body><main class="wrap">
<div class="logo-block">${LOGO_SVG}<span>Neural Evaluation, Monitoring &amp; Exploitation Security Intelligence System</span></div>
<h1>${esc(KIND_TITLE[run.kind] || run.kind)}</h1>
<p class="sub">${esc(run.target || '')}</p>
<p class="meta">${esc(new Date(run.startedAt || Date.now()).toLocaleString())} · ${esc(run.model || 'pattern scanner only')}${run.stats?.files ? ` · ${run.stats.files} files` : ''}${run.kind === 'scan' && s.confirmed !== undefined ? ` · ${s.confirmed || 0} confirmed, ${s.false_positive || 0} false positives removed` : ''}</p>
<div class="tally">${['critical', 'high', 'medium', 'low', 'info'].map((k) => `<div><div class="n sev ${k}">${s[k] || 0}</div><div class="l">${k[0].toUpperCase() + k.slice(1)}</div></div>`).join('')}</div>
<h2>Findings</h2><div class="list">${rows || '<div class="empty">No findings.</div>'}</div>
<p class="foot">Generated by N.E.M.E.S.I.S. ${esc(pkg.version)}. Secrets are redacted in this report. Nothing was sent to any telemetry service.</p>
</main></body></html>`;
}

export function toJunit(run) {
  const list = visible(run.findings);
  const x = (s) => esc(s);
  const cases = list
    .map((f) => {
      const failing = ['confirmed', 'unverified', 'disputed', 'uncertain'].includes(f.status) && sevRank(f.severity) >= 2;
      return `  <testcase classname="${x(f.ruleId)}" name="${x(`${f.title} (${f.file}:${f.line || 0})`)}">${failing ? `<failure type="${x(f.severity)}" message="${x(f.title)}">${x(f.verification?.explanation || f.snippet || '')}</failure>` : ''}</testcase>`;
    })
    .join('\n');
  const failures = (cases.match(/<failure/g) || []).length;
  return `<?xml version="1.0" encoding="UTF-8"?>\n<testsuites name="nemesis"><testsuite name="nemesis-${x(run.kind)}" tests="${list.length}" failures="${failures}">\n${cases}\n</testsuite></testsuites>\n`;
}

export function toCsv(run) {
  const list = visible(run.findings, { includeFalsePositives: true });
  const cell = (v) => {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; // spreadsheet formula injection defence
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const head = ['id', 'severity', 'status', 'rule', 'title', 'file', 'line', 'cwe', 'confidence', 'explanation'];
  const rows = list.map((f) => [f.id, f.severity, f.status, f.ruleId, f.title, f.file, f.line, f.cwe, f.verification?.confidence ?? f.confidence, f.verification?.explanation].map(cell).join(','));
  return [head.join(','), ...rows].join('\n') + '\n';
}
