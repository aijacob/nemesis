// Writes docs/rules.md from the rule tables. Run: npm run docs   (npm run docs -- --check fails when it is out of date)
import fs from 'node:fs';
import { RULES } from '../src/scan/rules/index.js';

const NAME = { secrets: 'Secrets', injection: 'Injection', web: 'Web', crypto: 'Cryptography', ai: 'AI applications', ci: 'GitHub Actions and Dependabot', agent: 'Agent and editor files', infrastructure: 'Infrastructure', 'data-flow': 'Data flow', 'denial-of-service': 'Denial of service' };
const NOTE = {
  'data-flow': 'Request input followed through variables, helper functions and imports to a dangerous call. JavaScript, TypeScript, Python, PHP and Go. When a line pattern already covers the line, the path is attached to that finding instead.',
  'denial-of-service': 'Each regular expression is run on text written to be hard for it, in a matcher that counts steps, and reported only when the work was seen to grow. JavaScript, TypeScript, Python, Java, Kotlin, PHP, Ruby and C#. Go and Rust are not affected.',
  ci: 'The workflow is read as a structure, so a check can combine the trigger, the permissions, what is checked out and what runs. The first four also exist as line patterns for files that are not valid YAML.',
  agent: 'Files that act when someone opens the project, and instruction files that AI agents read.',
};
const DEPS = ['Known vulnerability (OSV.dev), with CISA KEV and EPSS to show which are attacked', 'Malicious package (OSV MAL- advisory)', 'Typosquat of a popular package', 'Package does not exist in the registry (hallucinated)', 'Package first published under 30 days ago', 'License risk', 'Installed from outside the registry', 'Locked version published in the last few days (`--cooldown`)', 'Packages that run a script when installed'];
const MCP = ['Server launched unpinned through npx, uvx, bunx or pipx', 'Container privileged or with the Docker socket', 'Container image not pinned by digest', 'Plaintext secret in env', 'Remote server over plain HTTP', 'Filesystem server rooted at / or the home folder', 'Hardcoded credential in headers', 'Tool calls auto-approved', 'Servers that together let outside text move private data out', 'Server gives the agent attack tools (HexStrike, Kali, Metasploit, Burp and others)', 'Server listens on every network interface'];

const cell = (s) => String(s ?? '').replace(/\|/g, '\\|');
const out = ['# Detection rules', '', `${RULES.length} rules. Generated from \`src/scan/rules/\` and \`src/audit/\` by \`npm run docs\`; do not edit by hand. Run \`nemesis rules\` for the list in your version.`, '', 'Every match is a **candidate**. With a model connected, each one is verified (and high or critical ones challenged by an independent session) before it is reported as confirmed.', ''];
for (const cat of ['secrets', 'injection', 'data-flow', 'web', 'crypto', 'denial-of-service', 'ai', 'agent', 'ci', 'infrastructure']) {
  const list = RULES.filter((r) => r.category === cat).sort((a, b) => a.id.localeCompare(b.id));
  out.push(`## ${NAME[cat]}`, '');
  if (NOTE[cat]) out.push(NOTE[cat], '');
  // Line patterns name their languages. Checks that read a whole file explain themselves.
  const whole = ['data-flow', 'ci', 'agent'].includes(cat) ? list : list.filter((r) => r.why);
  const byLine = list.filter((r) => !whole.includes(r));
  if (byLine.length) out.push('| ID | Severity | Rule | CWE | OWASP | Languages |', '|---|---|---|---|---|---|', ...byLine.map((r) => `| ${r.id} | ${r.severity} | ${cell(r.title)} | ${r.cwe || ''} | ${r.owasp || ''} | ${r.langs.join(', ')} |`), '');
  if (byLine.length && whole.length) out.push('Judged on the whole file, and on the rest of the project where that settles it:', '');
  if (whole.length) out.push('| ID | Severity | Rule | CWE | Why it matters | Fix |', '|---|---|---|---|---|---|', ...whole.map((r) => `| ${r.id} | ${r.severity} | ${cell(r.title)} | ${r.cwe || ''} | ${cell(r.why)} | ${cell(r.fix)} |`), '');
}
for (const [title, prefix, list] of [['Dependency checks', 'NMS-DEP', DEPS], ['MCP config checks', 'NMS-MCP', MCP]]) out.push(`## ${title}`, '', '| ID | Check |', '|---|---|', ...list.map((x, i) => `| ${prefix}-${String(i + 1).padStart(3, '0')} | ${x} |`), '');
out.push('## Where the ideas come from', '', 'The checks are written for NEMESIS. These projects and write-ups shaped which weaknesses it looks for: [zizmor](https://github.com/zizmorcore/zizmor) (Apache 2.0) and [poutine](https://github.com/boostsecurityio/poutine) (Apache-2.0) for workflows, [Trail of Bits skills](https://github.com/trailofbits/skills) for agents in CI and for fail-open defaults, [gitleaks](https://github.com/gitleaks/gitleaks) (Apache 2.0) for credential formats, [GuardDog](https://github.com/DataDog/guarddog) (Apache-2.0) for install scripts, [Agent Scan](https://github.com/snyk/agent-scan) (Apache-2.0) for risky MCP combinations, and the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [EPSS](https://www.first.org/epss/) data feeds.', '');

const file = new URL('../docs/rules.md', import.meta.url);
const text = out.join('\n');
if (process.argv.includes('--check')) {
  const same = fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n') === text;
  if (!same) console.error('docs/rules.md is out of date. Run: npm run docs');
  process.exit(same ? 0 : 1);
}
fs.writeFileSync(file, text);
console.log(`docs/rules.md: ${RULES.length} rules`);
