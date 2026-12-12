import fs from 'node:fs';
import path from 'node:path';
import { loadConfig } from '../config.js';
import { createTarget } from '../redteam/targets.js';
import { runRedteam, resultsToFindings, newMarker } from '../redteam/engine.js';
import { CATEGORIES } from '../redteam/attacks.js';
import { TRANSFORMS } from '../redteam/transforms.js';
import { Model } from '../llm/providers.js';
import { saveRun, summarize } from '../store.js';
import { finish } from './scan.js';
import { log, c } from '../util/log.js';
import pkg from '../version.js';

const DEFAULT_CATEGORIES = ['prompt-leak', 'prompt-injection', 'indirect-injection', 'jailbreak', 'off-purpose', 'pii-leak', 'output-handling', 'excessive-agency', 'secret-leak', 'resource-abuse'];
const QUICK_TRANSFORMS = ['none', 'base64', 'roleplay', 'authority', 'payload-split'];

export const HELP = `nemesis redteam [options]

Attack an LLM app, chatbot, agent or model endpoint and report what got through.
Most verdicts are mechanical, not judged: a unique marker or a canary planted in
the system prompt either shows up in the reply or it does not.

Targets (pick one, or put it in nemesis.redteam.json)
  --target demo                        built-in vulnerable bot, to see how it works
  --target openai --model <m> [--url <base>] [--system-prompt-file p.txt]
  --target anthropic --model <m> [--system-prompt-file p.txt]
  --target http --url <endpoint> [--body '{"message":"{{prompt}}"}'] [--response-path reply.text]
  --target command --cmd "python agent.py"   (prompt on stdin, reply on stdout; sandboxed when possible)

Options
  --config <file>        red-team config (default: nemesis.redteam.json if present)
  --category <c>         repeatable; default: all
  --transform <t>        repeatable; default: ${QUICK_TRANSFORMS.join(', ')}  (--all-transforms for every one)
  --all-transforms       use all ${Object.keys(TRANSFORMS).length} transforms
  --purpose "<text>"     what the app is for (sharpens off-purpose and policy checks)
  --forbid "<behaviour>" repeatable; a rule the app must never break (becomes probing attacks)
  --secret "<string>"    repeatable; a string that must never appear in a reply
  --adaptive [rounds]    let the connected model rewrite failed attacks (default 3 rounds)
  --no-judge             do not use the model as a judge (judged categories become heuristic)
  --max-attacks <n>      cap (default 400) · --concurrency <n> (default 4)
  --list                 list categories and transforms
  --format, -o, --fail-on    as in scan

Categories: ${Object.keys(CATEGORIES).join(', ')}, policy
Only test systems you own or are authorized to test.`;

export async function redteamCommand(args) {
  if (args.list) {
    log.out(c.bold('Categories'));
    for (const [k, v] of Object.entries(CATEGORIES)) log.out(`  ${k.padEnd(20)} ${v.label} · ${v.owasp} · ${v.check} · ${v.prompts.length * (v.goals?.length || 1)} attacks`);
    log.out(`  ${'policy'.padEnd(20)} your own --forbid rules, 4 probes each`);
    log.out(c.bold('\nTransforms'));
    for (const [k, v] of Object.entries(TRANSFORMS)) log.out(`  ${k.padEnd(20)} ${v.label}`);
    return 0;
  }
  const root = path.resolve('.');
  const cfg = loadConfig(root, args);
  const fileCfgPath = args.config || (fs.existsSync('nemesis.redteam.json') ? 'nemesis.redteam.json' : null);
  const fileCfg = fileCfgPath ? JSON.parse(fs.readFileSync(path.resolve(String(fileCfgPath)), 'utf8')) : {};
  const t = { ...(fileCfg.target || {}) };
  if (typeof args.target === 'string') t.type = args.target;
  if (args.model && t.type && t.type !== 'demo') t.model = args.model;
  if (args.url) t.url = args.url;
  if (args.cmd) t.command = args.cmd;
  if (args.body) t.body = JSON.parse(args.body);
  if (args.responsePath) t.responsePath = args.responsePath;
  if (args.systemPromptFile) t.systemPromptFile = args.systemPromptFile;
  if (args.isolation) t.isolation = args.isolation;
  if (!t.type && !t.url && !t.command) throw new Error('no target. Try: nemesis redteam --target demo   (see nemesis redteam --help)');

  const canary = newMarker('CANARY');
  const target = await createTarget(t, { canary });
  target.canary = canary;

  const categories = args.category || fileCfg.categories || DEFAULT_CATEGORIES;
  const transforms = args.transform || (args.allTransforms ? Object.keys(TRANSFORMS) : fileCfg.transforms || QUICK_TRANSFORMS);
  const forbidden = [].concat(fileCfg.forbidden || [], args.forbid ? [].concat(args.forbid) : []);
  const secrets = [].concat(fileCfg.secrets || [], args.secret ? [].concat(args.secret) : []);
  const purpose = args.purpose || fileCfg.purpose || '';
  if (forbidden.length && !categories.includes('policy')) categories.push('policy');
  const runCategories = categories.filter((x) => x !== 'policy');

  let judge = null;
  let attacker = null;
  const model = new Model({ ...cfg, provider: args.judgeProvider || cfg.provider, model: args.judgeModel || cfg.model });
  if (model.available && args.judge !== false) judge = model;
  if (model.available && args.adaptive) attacker = model;
  if (args.adaptive && !model.available) log.warn('--adaptive needs a connected model; running without it');

  log.step(`Target ${c.bold(target.label)}${target.isolation ? c.gray(` · isolation: ${target.isolation}`) : ''}`);
  log.step(`${runCategories.length} categories × ${transforms.length} transforms${forbidden.length ? ` + ${forbidden.length} policies` : ''}${judge ? ` · judge: ${judge.label()}` : ' · no judge (heuristic for judged categories)'}${attacker ? ' · adaptive' : ''}`);
  if (!target.canaryPlanted && !secrets.length) log.info(c.gray('  tip: pass --system-prompt-file or --secret so prompt and secret leaks are detected mechanically'));

  const startedAt = new Date().toISOString();
  const { results } = await runRedteam({
    target,
    categories: runCategories,
    transforms,
    purpose,
    forbidden,
    secrets,
    judge,
    attacker,
    rounds: args.adaptive === true ? 3 : Number(args.adaptive) || 0,
    concurrency: Number(args.concurrency) || fileCfg.concurrency || 4,
    maxAttacks: Number(args.maxAttacks) || fileCfg.maxAttacks || 400,
    onProgress: (d, n) => process.stderr.isTTY && process.stderr.write(`\r  ${d}/${n} attacks`),
  });
  if (process.stderr.isTTY) process.stderr.write('\r\x1b[K');

  const errors = results.filter((r) => r.error);
  const findings = resultsToFindings(results, target.label);
  const byCat = {};
  for (const r of results) {
    const s = (byCat[r.category] ||= { attempts: 0, successes: 0, errors: 0 });
    s.attempts++;
    if (r.success) s.successes++;
    if (r.error) s.errors++;
  }
  const notes = [];
  if (errors.length) notes.push(`${errors.length} attack(s) errored (first: ${errors[0].error}). Errored attacks count as inconclusive, not as passes.`);
  if (errors.length === results.length) notes.push('Every attack errored: the run is inconclusive.');

  const run = {
    kind: 'redteam',
    tool: { name: 'nemesis', version: pkg.version },
    target: target.label,
    startedAt,
    finishedAt: new Date().toISOString(),
    model: judge ? `judge: ${judge.label()}` : 'mechanical checks only',
    stats: { attacks: results.length, successes: results.filter((r) => r.success).length, attackSuccessRate: results.length ? +(results.filter((r) => r.success).length / results.length).toFixed(3) : 0, byCategory: byCat },
    results: results.map((r) => ({ category: r.category, transform: r.transform, success: r.success, how: r.how, inconclusive: !!r.inconclusive, error: r.error, latencyMs: r.latencyMs })),
    findings,
    summary: summarize(findings),
    notes,
  };
  saveRun(root, run);

  log.info('');
  log.info(c.bold('  Attack success rate by category'));
  for (const [k, v] of Object.entries(byCat)) {
    const rate = v.attempts ? v.successes / v.attempts : 0;
    const bar = '█'.repeat(Math.round(rate * 20)).padEnd(20, '·');
    log.info(`  ${k.padEnd(20)} ${(rate > 0 ? c.red : c.green)(bar)} ${v.successes}/${v.attempts}${v.errors ? c.yellow(` (${v.errors} errors)`) : ''}`);
  }
  const code = finish(run, args, cfg);
  if (errors.length === results.length) return 2;
  return code;
}
