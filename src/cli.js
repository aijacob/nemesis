import { parseArgs } from './util/args.js';
import { log, c, setQuiet } from './util/log.js';
import pkg from './version.js';

const BOOLEAN = [
  'verify', 'deep', 'consensus', 'offline', 'quiet', 'include-tests', 'pr', 'yes', 'json', 'all', 'dry-run',
  'no-open', 'force', 'judge', 'sbom-only', 'check-registry', 'exploited', 'help', 'version', 'list', 'all-transforms', 'user',
];
const MULTI = ['ignore', 'category', 'transform', 'allow-host'];
const COLLECT = ['forbid', 'secret'];
// Options that take a value. Anything not listed here or above is refused, so a typo such as
// --fail-onn cannot quietly leave a CI gate at its default.
const VALUED = [
  'adaptive', 'base-url', 'body', 'cmd', 'concurrency', 'config', 'cooldown', 'deep-files', 'diff', 'expires', 'fail-on',
  'format', 'isolation', 'judge-model', 'judge-provider', 'kind', 'limit', 'max-attacks', 'max-verify', 'min-confidence',
  'min-severity', 'model', 'open', 'output', 'path', 'port', 'provider', 'purpose', 'reason', 'remove', 'response-path', 'run',
  'save', 'sbom', 'severity', 'status', 'system-prompt-file', 'target', 'test', 'test-command', 'url',
];
const ALIAS = { o: 'output', f: 'format', h: 'help', v: 'version', q: 'quiet', y: 'yes' };

const COMMANDS = {
  scan: () => import('./commands/scan.js').then((m) => [m.scanCommand, m.HELP]),
  fix: () => import('./commands/fix.js').then((m) => [m.fixCommand, m.HELP]),
  import: () => import('./commands/import.js').then((m) => [m.importCommand, m.HELP]),
  deps: () => import('./commands/deps.js').then((m) => [m.depsCommand, m.HELP]),
  sbom: () => import('./commands/deps.js').then((m) => [(a) => m.depsCommand({ ...a, sbomOnly: true }), m.HELP]),
  redteam: () => import('./commands/redteam.js').then((m) => [m.redteamCommand, m.HELP]),
  mcp: () => import('./commands/mcp.js').then((m) => [m.mcpCommand, m.HELP]),
  console: () => import('./commands/console.js').then((m) => [m.consoleCommand, m.HELP]),
  report: () => import('./commands/report.js').then((m) => [m.reportCommand, m.HELP]),
  findings: () => import('./commands/report.js').then((m) => [m.findingsCommand, m.FINDINGS_HELP]),
  suppress: () => import('./commands/report.js').then((m) => [m.suppressCommand, m.SUPPRESS_HELP]),
  ci: () => import('./commands/ci.js').then((m) => [m.ciCommand, m.HELP]),
  models: () => import('./commands/models.js').then((m) => [m.modelsCommand, m.HELP]),
  rules: () => import('./commands/models.js').then((m) => [m.rulesCommand, m.RULES_HELP]),
  doctor: () => import('./commands/models.js').then((m) => [m.doctorCommand, m.DOCTOR_HELP]),
  init: () => import('./commands/ci.js').then((m) => [m.initCommand, m.INIT_HELP]),
};

const USAGE = `${'N.E.M.E.S.I.S.'} ${pkg.version}
Neural Evaluation, Monitoring & Exploitation Security Intelligence System

Usage: nemesis <command> [options]

Find and prove
  scan [path]          scan code; the model verifies every candidate (--deep for model-led review)
  import <report...>   merge and verify findings from Semgrep, CodeQL, Trivy, Gitleaks and any SARIF tool
  deps [path]          dependency audit: CVEs and which are exploited now, malicious, typosquatted, hallucinated
                       and hours-old packages, licenses
  sbom [path]          write a CycloneDX SBOM
  redteam              attack an LLM app, agent or endpoint (prompt injection, jailbreaks, leaks)
  mcp [path]           audit MCP server configs and tool definitions

Fix
  fix <id|all>         one branch and pull request per finding, tests run first

Review
  console              local web console (127.0.0.1 only, token protected)
  findings             list findings from the latest run
  report               re-render a saved run (html, sarif, markdown, junit, csv, json)
  suppress <id>        mark a finding as accepted risk, with a reason (committed, shared with your team)

Set up
  init                 create .nemesis.json for this repository
  ci init              add the GitHub Action (scan every pull request)
  models               list model providers and which one is connected
  rules                list every detection rule
  doctor               check your environment

Global options
  --provider <id>  --model <name>  --offline  --quiet  --format <f>  -o <file>

Zero telemetry. Zero runtime dependencies. Every feature is free.
Only scan code you own or are authorized to test.`;

export async function main(argv) {
  const args = parseArgs(argv, { boolean: BOOLEAN, multi: MULTI, collect: COLLECT, alias: ALIAS, known: VALUED });
  if (args.version) {
    log.out(pkg.version);
    return 0;
  }
  const name = args._.shift();
  if (!name || name === 'help') {
    if (name === 'help' && args._[0] && COMMANDS[args._[0]]) {
      const [, help] = await COMMANDS[args._[0]]();
      log.out(help);
      return 0;
    }
    log.out(USAGE);
    return name ? 0 : args.help ? 0 : 0;
  }
  const loader = COMMANDS[name];
  if (!loader) {
    log.error(`unknown command "${name}"`);
    log.info(c.gray('run: nemesis help'));
    return 2;
  }
  const [fn, help] = await loader();
  if (args.help) {
    log.out(help);
    return 0;
  }
  if (args.quiet) setQuiet(true);
  return fn(args);
}
