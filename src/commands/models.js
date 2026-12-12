import { PROVIDERS, detectProvider, Model } from '../llm/providers.js';
import { loadConfig, saveGlobal, GLOBAL_DIR } from '../config.js';
import { RULES } from '../scan/rules/index.js';
import { which } from '../util/proc.js';
import { allowedHosts } from '../util/net.js';
import { log, c, sevColor } from '../util/log.js';
import pkg from '../version.js';

export const HELP = `nemesis models [test] [--provider <id> --model <name>] [--save]

List supported model providers and which one is active. Keys are read from
environment variables only and never written to disk.
  nemesis models test      send one tiny request to check the connection
  --save                   store provider and model (not keys) in ~/.nemesis/config.json`;

export const RULES_HELP = `nemesis rules [--category <c>] [--json]   List every detection rule.`;
export const DOCTOR_HELP = `nemesis doctor   Check Node, git, gh, sandbox support, model connection and network policy.`;

export async function modelsCommand(args) {
  const cfg = loadConfig(process.cwd(), args);
  if (args.save) {
    saveGlobal({ ...(args.provider ? { provider: args.provider } : {}), ...(args.model ? { model: args.model } : {}), ...(args.baseUrl ? { baseUrl: args.baseUrl } : {}) });
    log.ok(`saved to ${GLOBAL_DIR}/config.json`);
  }
  const active = detectProvider(cfg);
  if (args._[0] === 'test') {
    const m = new Model(cfg);
    if (!m.available) throw new Error('no model connected');
    const t0 = Date.now();
    const reply = await m.chat({ messages: [{ role: 'user', content: 'Reply with the single word: ready' }], maxTokens: 20 });
    log.ok(`${m.label()} answered "${reply.trim().slice(0, 40)}" in ${Date.now() - t0} ms`);
    return 0;
  }
  log.out(c.bold('Model providers'));
  for (const [id, p] of Object.entries(PROVIDERS)) {
    const has = p.keyEnv ? !!process.env[p.keyEnv] : p.local;
    const mark = id === active ? c.green('● active') : has && p.keyEnv ? c.cyan('○ key found') : c.gray('○');
    log.out(`  ${id.padEnd(18)} ${mark.padEnd(20)} ${c.gray(`${p.keyEnv || 'no key'} · default ${p.defaultModel || '(set NEMESIS_MODEL)'}`)}`);
  }
  log.out('');
  if (active) log.out(`Active: ${new Model(cfg).label()}   (override with --provider/--model or NEMESIS_PROVIDER/NEMESIS_MODEL)`);
  else log.out(`No model connected. Example:\n  ${process.platform === 'win32' ? '$env:ANTHROPIC_API_KEY="sk-ant-..."' : 'export ANTHROPIC_API_KEY="sk-ant-..."'}\nLocal models: nemesis scan --provider ollama --model qwen2.5-coder:14b`);
  return 0;
}

export async function rulesCommand(args) {
  let list = RULES;
  if (args.category) list = list.filter((r) => [].concat(args.category).includes(r.category));
  if (args.json) {
    log.out(JSON.stringify(list.map(({ pattern, notIf, requiresFile, requiresFileNot, fileFilter, requiresNear, ...r }) => r), null, 2));
    return 0;
  }
  let cat = '';
  for (const r of list) {
    if (r.category !== cat) {
      cat = r.category;
      log.out('\n' + c.bold(cat));
    }
    log.out(`  ${r.id.padEnd(13)} ${sevColor(r.severity)(r.severity.padEnd(8))} ${r.title} ${c.gray([r.cwe, r.owasp].filter(Boolean).join(' · '))}`);
  }
  log.out(`\n${list.length} pattern rules, plus model-led review (--deep), 7 dependency checks, 8 MCP config checks and 10 red-team categories plus your own policies.`);
  return 0;
}

export async function doctorCommand(args) {
  const cfg = loadConfig(process.cwd(), args);
  const row = (ok, label, detail) => log.out(`  ${ok === true ? c.green('✓') : ok === false ? c.red('✗') : c.yellow('!')} ${label.padEnd(22)} ${c.gray(detail || '')}`);
  log.out(c.bold(`N.E.M.E.S.I.S. ${pkg.version} doctor`));
  const node = Number(process.versions.node.split('.')[0]);
  row(node >= 20, 'Node.js', process.versions.node);
  row(!!(await which('git')), 'git', (await which('git')) || 'needed for fix and --diff');
  row((await which('gh')) ? true : null, 'GitHub CLI', (await which('gh')) || 'optional, for nemesis fix --pr (or set GITHUB_TOKEN)');
  const sandbox = process.platform === 'linux' ? await which('bwrap') : process.platform === 'darwin' ? await which('sandbox-exec') : null;
  row(sandbox ? true : null, 'Agent sandbox', sandbox || (process.platform === 'win32' ? 'command targets run unsandboxed on Windows' : 'install bubblewrap to sandbox red-team command targets'));
  const m = new Model(cfg);
  row(m.available ? true : null, 'Model', m.available ? m.label() : 'none (scans return unverified pattern matches)');
  row(true, 'Telemetry', 'none. nemesis has no analytics or crash reporting code.');
  row(true, 'Network allowlist', allowedHosts().join(', '));
  row(true, 'Platform', `${process.platform} ${process.arch}`);
  return 0;
}
