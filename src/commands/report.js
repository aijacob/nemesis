import fs from 'node:fs';
import path from 'node:path';
import { loadRun, listRuns, latestRun, addSuppression, removeSuppression, loadSuppressions } from '../store.js';
import { render } from '../report/index.js';
import { log, c, sevColor } from '../util/log.js';

export const HELP = `nemesis report [run-id|latest] [--format html|sarif|markdown|junit|csv|json] [-o file]

Re-render a saved run. Without a run id, lists saved runs.`;

export const FINDINGS_HELP = `nemesis findings [--kind scan|deps|redteam|mcp] [--status confirmed] [--json]

List findings from the latest run of a kind (default scan).`;

export const SUPPRESS_HELP = `nemesis suppress <finding-id> --reason "<why this is acceptable>" [--expires 2027-06-30]
nemesis suppress --list
nemesis suppress --remove <finding-id>

Suppressions live in .nemesis/suppressions.json. Commit it so your team and CI share the decision.
You can also put "nemesis-ignore NMS-XXX-000" in a comment on or above the line.`;

export async function reportCommand(args) {
  const root = path.resolve(args.path || '.');
  const id = args._[0];
  if (!id) {
    const runs = listRuns(root);
    if (!runs.length) {
      log.info('No saved runs yet. Run: nemesis scan');
      return 0;
    }
    for (const r of runs.slice(0, 30)) {
      const s = r.summary || {};
      log.out(`${r.id}  ${c.gray(r.kind.padEnd(8))} ${sevColor('critical')(s.critical || 0)}/${sevColor('high')(s.high || 0)}/${sevColor('medium')(s.medium || 0)}/${sevColor('low')(s.low || 0)}  ${c.gray(r.target || '')}`);
    }
    return 0;
  }
  const run = loadRun(root, id);
  if (!run) throw new Error(`no run ${id}`);
  const format = args.format || (args.output ? { '.html': 'html', '.sarif': 'sarif', '.md': 'markdown', '.xml': 'junit', '.csv': 'csv', '.json': 'json' }[path.extname(String(args.output))] : 'text') || 'text';
  const out = render(run, format);
  if (args.output) {
    fs.writeFileSync(path.resolve(String(args.output)), out);
    log.ok(`written to ${args.output}`);
  } else log.out(out);
  return 0;
}

export async function findingsCommand(args) {
  const root = path.resolve(args.path || '.');
  const run = latestRun(root, args.kind || 'scan');
  if (!run) {
    log.info(`No ${args.kind || 'scan'} run yet.`);
    return 0;
  }
  let list = run.findings;
  if (args.status) list = list.filter((f) => f.status === args.status);
  if (args.severity) list = list.filter((f) => f.severity === args.severity);
  if (args.json) {
    log.out(JSON.stringify(list, null, 2));
    return 0;
  }
  log.out(render({ ...run, findings: list }, 'text'));
  return 0;
}

export async function suppressCommand(args) {
  const root = path.resolve(args.path || '.');
  if (args.list) {
    const list = loadSuppressions(root);
    if (!list.length) log.info('No suppressions.');
    for (const s of list) log.out(`${s.fingerprint}  ${c.gray(s.ruleId || '')} ${s.file || ''}  ${s.reason}  ${c.gray(`${s.by}, ${s.at.slice(0, 10)}${s.expires ? `, expires ${s.expires}` : ''}`)}`);
    return 0;
  }
  if (args.remove) {
    const n = removeSuppression(root, String(args.remove));
    log.ok(n ? 'removed' : 'not found');
    return 0;
  }
  const id = args._[0];
  if (!id) throw new Error('nemesis suppress <finding-id> --reason "..."');
  if (!args.reason || args.reason === true) throw new Error('a reason is required: --reason "why this is acceptable"');
  let f = null;
  for (const kind of ['scan', 'deps', 'redteam', 'mcp']) {
    const run = latestRun(root, kind);
    f = run?.findings.find((x) => x.id === id || x.id.startsWith(id));
    if (f) break;
  }
  const fp = f ? f.id : id;
  addSuppression(root, { fingerprint: fp, reason: args.reason, ruleId: f?.ruleId, file: f?.file, expires: args.expires });
  log.ok(`suppressed ${fp}${f ? ` (${f.title})` : ''}. Commit .nemesis/suppressions.json to share it.`);
  return 0;
}
