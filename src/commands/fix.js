import path from 'node:path';
import { loadConfig } from '../config.js';
import { Model } from '../llm/providers.js';
import { latestRun, loadRun } from '../store.js';
import { proposeAndApply, detectTestCommand } from '../fix/fixer.js';
import { git, isRepo, isClean, currentBranch, remoteUrl, parseGithubRemote, safeBranchName } from '../util/git.js';
import { run, which } from '../util/proc.js';
import { request } from '../util/net.js';
import { log, c, sevRank } from '../util/log.js';

export const HELP = `nemesis fix <finding-id | all> [options]

Fix findings from the latest scan. Each fix gets its own branch
(nemesis/fix-<id>), your tests run before anything is committed, and a failed
test run is fed back to the model once before the attempt is discarded.
nemesis never commits to or pushes your base branch.

Options
  --pr                 push the branch and open a pull request (gh CLI, or GITHUB_TOKEN)
  --test "<cmd>"       test command (default: detected from package.json, pytest, go, cargo)
  --no-test            commit without running tests (not recommended)
  --min-severity <s>   with "all": lowest severity to fix (default medium)
  --run <id>           use a specific saved scan run instead of the latest
  --dry-run            show the proposed diff, change nothing
  --limit <n>          with "all": at most n fixes (default 10)
`;

export async function fixCommand(args) {
  const root = path.resolve(args.path || '.');
  const target = args._[0];
  if (!target) throw new Error('which finding? nemesis fix <id> or nemesis fix all (ids are in: nemesis findings)');
  const cfg = loadConfig(root, args);
  const model = new Model(cfg);
  if (!model.available) throw new Error('fixing needs a model. Set ANTHROPIC_API_KEY or OPENAI_API_KEY (see: nemesis models)');
  if (!(await isRepo(root))) throw new Error('nemesis fix works inside a git repository');
  if (!args.dryRun && !(await isClean(root))) throw new Error('you have uncommitted changes; commit or stash them first');

  const scan = args.run ? loadRun(root, String(args.run)) : latestRun(root, 'scan');
  if (!scan) throw new Error('no scan found. Run: nemesis scan');

  let targets;
  if (target === 'all') {
    const min = sevRank(args.minSeverity || 'medium');
    targets = scan.findings.filter((f) => f.status === 'confirmed' && sevRank(f.severity) >= min).slice(0, Number(args.limit) || 10);
    if (!targets.length) {
      log.info('Nothing to fix: no confirmed findings at that severity. (Unverified findings are never auto-fixed; run a scan with a model connected.)');
      return 0;
    }
  } else {
    const f = scan.findings.find((x) => x.id === target || x.id.startsWith(target));
    if (!f) throw new Error(`no finding ${target} in run ${scan.id}`);
    targets = [f];
  }

  const testCommand = args.test === false ? '' : typeof args.test === 'string' ? args.test : cfg.testCommand || detectTestCommand(root);
  if (!testCommand && args.test !== false) log.warn('no test command found; fixes will be committed without a test run (pass --test "<cmd>")');

  const base = await currentBranch(root);
  if (base.startsWith('nemesis/')) throw new Error(`you are on ${base}; switch to your base branch first`);
  const results = [];

  for (const f of targets) {
    log.step(`${c.bold(f.title)} ${c.gray(`${f.file}:${f.line} · ${f.id}`)}`);
    const branch = safeBranchName(`nemesis/fix-${f.id.slice(0, 8)}-${slug(f.ruleId)}`);
    if (!args.dryRun) {
      const exists = await git(root, ['rev-parse', '--verify', '--quiet', branch]);
      if (exists.code === 0) {
        log.warn(`  branch ${branch} already exists, skipping`);
        results.push({ id: f.id, ok: false, reason: 'branch exists' });
        continue;
      }
      await git(root, ['checkout', '-q', '-b', branch, base], { allowFail: false });
    }
    let res;
    try {
      res = await proposeAndApply(root, f, model, { testCommand: args.dryRun ? '' : testCommand, log: (m) => log.info(c.gray(m)) });
    } catch (e) {
      res = { ok: false, reason: e.message };
    }

    if (!res.ok) {
      log.error(`  not fixed: ${res.reason.split('\n')[0]}`);
      if (!args.dryRun) await abandon(root, base, branch);
      results.push({ id: f.id, ok: false, reason: res.reason });
      continue;
    }

    if (args.dryRun) {
      const d = await git(root, ['diff', '--', ...res.files]);
      log.out(d.stdout || '(no diff)');
      res.revert();
      results.push({ id: f.id, ok: true, dryRun: true });
      continue;
    }

    await git(root, ['add', '--', ...res.files], { allowFail: false });
    const msg = [
      `fix(security): ${oneLine(res.plan.summary || f.title)}`,
      '',
      oneLine(res.plan.explanation || ''),
      '',
      `Finding: ${f.ruleId}${f.cwe ? ` (${f.cwe})` : ''} at ${f.file}:${f.line}`,
      `NEMESIS-Finding: ${f.id}`,
      res.testsRan ? `Tests: ${testCommand} passed` : 'Tests: not run',
    ].join('\n');
    await git(root, ['commit', '-q', '-m', msg], { allowFail: false });
    log.ok(`  committed on ${c.cyan(branch)}${res.testsRan ? ' (tests passed)' : ''}${res.patternCleared ? '' : c.yellow(' · pattern still matches, review the change')}`);

    let prUrl = null;
    if (args.pr) {
      try {
        prUrl = await openPr(root, { base, branch, finding: f, plan: res.plan, testCommand: res.testsRan ? testCommand : null });
        log.ok(`  pull request: ${prUrl}`);
      } catch (e) {
        log.error(`  could not open the pull request: ${e.message}`);
      }
    }
    await git(root, ['checkout', '-q', base], { allowFail: false });
    results.push({ id: f.id, ok: true, branch, prUrl, patternCleared: res.patternCleared });
  }

  const ok = results.filter((r) => r.ok).length;
  log.info('');
  log.info(`${ok}/${results.length} fixed${args.dryRun ? ' (dry run)' : ''}.${ok && !args.pr && !args.dryRun ? ` Review with: git log ${base}..nemesis/fix-…   Open PRs with --pr.` : ''}`);
  return ok === results.length ? 0 : 1;
}

async function abandon(root, base, branch) {
  await git(root, ['checkout', '-q', '--', '.']);
  await git(root, ['checkout', '-q', base]);
  await git(root, ['branch', '-q', '-D', branch]);
}

async function openPr(root, { base, branch, finding, plan, testCommand }) {
  if (!branch.startsWith('nemesis/') || branch === base) throw new Error('refusing to push a non-nemesis branch');
  const push = await git(root, ['push', '-u', 'origin', branch]);
  if (push.code !== 0) throw new Error(push.stderr.trim() || 'git push failed');
  const title = `fix(security): ${oneLine(plan.summary || finding.title)}`.slice(0, 200);
  const body = [
    `**${finding.title}** in \`${finding.file}:${finding.line}\``,
    '',
    `| Severity | Rule | CWE |`,
    `|---|---|---|`,
    `| ${finding.severity} | ${finding.ruleId} | ${finding.cwe || 'n/a'} |`,
    '',
    '### What was wrong',
    finding.verification?.explanation || finding.snippet || '',
    '',
    '### What changed',
    plan.explanation || '',
    '',
    '### Testing',
    testCommand ? `\`${testCommand}\` passed before this commit.` : 'No automated tests were run. Please test manually.',
    plan.testHint ? `\nSuggested check: ${plan.testHint}` : '',
    '',
    `<sub>Opened by N.E.M.E.S.I.S. · finding \`${finding.id}\`. Review before merging.</sub>`,
  ].join('\n');

  if (await which('gh')) {
    const r = await run('gh', ['pr', 'create', '--base', base, '--head', branch, '--title', title, '--body', body], { cwd: root });
    if (r.code === 0) return r.stdout.trim().split(/\r?\n/).pop();
    if (!process.env.GITHUB_TOKEN) throw new Error(r.stderr.trim());
  }
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  if (!token) throw new Error('install the GitHub CLI (gh) or set GITHUB_TOKEN to open pull requests');
  const gh = parseGithubRemote(await remoteUrl(root));
  if (!gh) throw new Error('origin is not a GitHub repository');
  const res = await request(`https://api.github.com/repos/${gh.owner}/${gh.repo}/pulls`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json', 'content-type': 'application/json' },
    body: { title, body, head: branch, base },
  });
  if (!res.ok) throw new Error(`GitHub API ${res.status}: ${res.data?.message || ''}`);
  return res.data.html_url;
}

function slug(s) {
  return String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 30);
}

function oneLine(s) {
  return String(s).replace(/\s+/g, ' ').trim().slice(0, 500);
}
