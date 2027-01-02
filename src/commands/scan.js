import fs from 'node:fs';
import path from 'node:path';
import { loadConfig } from '../config.js';
import { scanRepo } from '../scan/engine.js';
import { verifyFindings, pickDeepFiles, deepReview } from '../verify/verifier.js';
import { Model } from '../llm/providers.js';
import { saveRun, summarize, suppressedSet } from '../store.js';
import { render } from '../report/index.js';
import { log, c, sevRank } from '../util/log.js';
import { setOffline } from '../util/net.js';
import { isRepo, changedFiles } from '../util/git.js';
import pkg from '../version.js';

export const HELP = `nemesis scan [path] [options]

Find security risks in a repository. A pattern pass flags candidates, then the
connected model reads the code around each one and confirms or rejects it.
High and critical findings get a second, independent session that tries to
refute them (consensus verification).

Options
  --no-verify            pattern pass only (no model calls)
  --deep                 also let the model review the riskiest files for bugs no pattern covers
  --deep-files <n>       how many files the deep review reads (default 12)
  --diff <base>          only scan files changed since <base> (for pull requests)
  --format <f>           text | json | sarif | markdown | html | junit | csv (default text)
  -o, --output <file>    write the report to a file
  --fail-on <sev>        exit 1 when a finding at or above this severity remains (default high; "none" to never fail)
  --max-verify <n>       cap on findings sent to the model (default 60)
  --no-consensus         skip the second-opinion pass
  --include-tests        also scan test and fixture folders
  --ignore <glob>        extra paths to skip (repeatable)
  --provider, --model    pick the model (see: nemesis models)
  --offline              no network at all; implies --no-verify
  --quiet                only print the report
`;

export async function scanCommand(args) {
  const root = path.resolve(args._[0] || '.');
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) throw new Error(`not a directory: ${root}`);
  const cfg = loadConfig(root, args);
  if (cfg._droppedProjectKeys.length) log.warn(`ignored ${cfg._droppedProjectKeys.join(', ')} in .nemesis.json (only your own global config or environment can set these)`);
  if (cfg.offline) {
    setOffline(true);
    cfg.verify = false;
  }
  const startedAt = new Date().toISOString();
  const notes = [];

  let only = null;
  if (args.diff) {
    if (!(await isRepo(root))) throw new Error('--diff needs a git repository');
    only = await changedFiles(root, String(args.diff));
    if (only === null) throw new Error(`could not diff against ${args.diff}`);
    log.step(`Scanning ${only.length} changed file(s) since ${args.diff}`);
  } else {
    log.step(`Scanning ${c.bold(root)}`);
  }

  const t0 = Date.now();
  const { findings, stats } = await scanRepo(root, cfg, { files: only, suppressed: suppressedSet(root) });
  log.ok(`Pattern pass: ${findings.length} candidate(s) in ${stats.files} files (${Date.now() - t0} ms)`);

  if (stats.regexLimit) notes.push('This project has a great many regular expressions. Some were not measured for hangs; scan its folders one at a time to cover them all.');

  let model = null;
  let all = findings;
  if (cfg.verify) {
    model = new Model(cfg);
    if (!model.available) {
      notes.push('No model connected, so findings are unverified pattern matches. Connect one with ANTHROPIC_API_KEY or OPENAI_API_KEY (nemesis models).');
      model = null;
    }
  }
  if (model) {
    log.step(`Verifying with ${model.label()}${cfg.consensus ? ' + consensus' : ''}`);
    const { skipped } = await verifyFindings(root, findings, model, cfg, {
      onProgress: (d, n, f) => process.stderr.isTTY && process.stderr.write(`\r  ${d}/${n} ${c.gray(f.status.padEnd(15))}`),
    });
    if (process.stderr.isTTY) process.stderr.write('\r\x1b[K');
    if (skipped) notes.push(`${skipped} lower-ranked candidate(s) were not verified (raise --max-verify).`);
    if (args.deep) {
      const files = pickDeepFiles(root, cfg, findings, Number(args.deepFiles) || 12);
      log.step(`Deep review of ${files.length} high-risk file(s)`);
      const extra = await deepReview(root, files, model, cfg, {
        onProgress: (d, n) => process.stderr.isTTY && process.stderr.write(`\r  ${d}/${n}`),
      });
      if (process.stderr.isTTY) process.stderr.write('\r\x1b[K');
      // Drop model findings on a line the pattern pass already covered.
      const covered = new Set(findings.map((f) => `${f.file}:${f.line}`));
      all = [...findings, ...extra.filter((f) => !covered.has(`${f.file}:${f.line}`))];
    }
    log.ok(`Verified · ${model.usage.calls} model call(s), ${model.usage.inputTokens + model.usage.outputTokens} tokens`);
  } else if (args.deep) {
    notes.push('--deep needs a connected model.');
  }

  all.sort((a, b) => sevRank(b.severity) - sevRank(a.severity) || statusRank(a.status) - statusRank(b.status));
  const run = {
    kind: 'scan',
    tool: { name: 'nemesis', version: pkg.version },
    target: root,
    startedAt,
    finishedAt: new Date().toISOString(),
    model: model ? model.label() : null,
    usage: model ? model.usage : null,
    stats,
    diff: args.diff || null,
    findings: all,
    summary: summarize(all.filter((f) => f.status !== 'false_positive')),
    notes,
  };
  run.summary.false_positive = all.filter((f) => f.status === 'false_positive').length;
  saveRun(root, run);
  return finish(run, args, cfg);
}

function statusRank(s) {
  return ['confirmed', 'disputed', 'uncertain', 'unverified', 'false_positive'].indexOf(s);
}

export function finish(run, args, cfg) {
  const format = args.format || (args.output ? formatFromExt(args.output) : 'text');
  const out = render(run, format);
  if (args.output) {
    fs.writeFileSync(path.resolve(String(args.output)), out);
    log.ok(`Report written to ${args.output}`);
    if (format !== 'text') log.info(render(run, 'text'));
  } else {
    log.out(out);
  }
  const failOn = String(args.failOn || cfg.failOn || 'high').toLowerCase();
  if (failOn === 'none') return 0;
  const threshold = sevRank(failOn);
  const blocking = run.findings.filter((f) => f.status !== 'false_positive' && f.status !== 'disputed' && sevRank(f.severity) >= threshold);
  return blocking.length ? 1 : 0;
}

function formatFromExt(file) {
  const ext = path.extname(String(file)).toLowerCase();
  return { '.json': 'json', '.sarif': 'sarif', '.md': 'markdown', '.html': 'html', '.htm': 'html', '.xml': 'junit', '.csv': 'csv' }[ext] || 'text';
}
