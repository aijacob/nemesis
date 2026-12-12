import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadConfig } from '../config.js';
import { fingerprint, scanText } from '../scan/engine.js';
import { walk, readText, langOf } from '../util/fs.js';
import { mask, SECRET_PATTERNS } from '../util/redact.js';
import { saveRun, summarize } from '../store.js';
import { finish } from './scan.js';
import { log } from '../util/log.js';
import pkg from '../version.js';

export const HELP = `nemesis mcp [path] [options]

Audit Model Context Protocol setups:
  - MCP client configs in the repo (.mcp.json, .cursor/mcp.json, .vscode/mcp.json, claude_desktop_config.json)
    and, with --user, the ones in your home folder
  - unpinned "npx -y" / "uvx" servers (every launch can pull a new, possibly hijacked version)
  - plaintext secrets in server env blocks, plain-HTTP remote servers, filesystem servers rooted at / or ~
  - MCP server source code: tool poisoning, hidden Unicode, shell and file access from tool arguments

Options
  --user        also audit MCP configs in your home folder (Claude Desktop, Cursor, VS Code, Windsurf)
  --format, -o, --fail-on    as in scan
`;

const REPO_CONFIGS = ['.mcp.json', 'mcp.json', '.cursor/mcp.json', '.vscode/mcp.json', '.windsurf/mcp.json', 'claude_desktop_config.json', '.claude/settings.json', '.gemini/settings.json'];

function userConfigs() {
  const h = os.homedir();
  const ad = process.env.APPDATA || path.join(h, 'AppData', 'Roaming');
  return [
    path.join(h, 'Library/Application Support/Claude/claude_desktop_config.json'),
    path.join(ad, 'Claude/claude_desktop_config.json'),
    path.join(h, '.config/Claude/claude_desktop_config.json'),
    path.join(h, '.cursor/mcp.json'),
    path.join(h, '.codeium/windsurf/mcp_config.json'),
    path.join(h, '.claude.json'),
    path.join(h, '.gemini/settings.json'),
  ];
}

export function auditMcpConfig(file, label) {
  const out = [];
  let j;
  try {
    j = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return out;
  }
  const servers = j.mcpServers || j.servers || j.mcp?.servers || {};
  const add = (name, ruleId, title, severity, explanation, fix, cwe) =>
    out.push({ id: fingerprint(ruleId, label, name + title), ruleId, title: `${name}: ${title}`, severity, category: 'mcp', cwe, file: label, line: 0, column: 0, source: 'mcp', status: 'confirmed', verification: { explanation, fix } });

  for (const [name, s] of Object.entries(servers)) {
    const args = (s.args || []).map(String);
    const cmd = String(s.command || '');
    const url = String(s.url || s.serverUrl || '');
    if (/(^|[\\/])(npx|bunx|pnpm|uvx|pipx)(\.cmd|\.exe)?$/i.test(cmd)) {
      const pkgArg = args.find((a) => !a.startsWith('-') && a !== 'dlx' && a !== 'run');
      if (pkgArg && !/@\d|==\d|@sha256:/.test(pkgArg.replace(/^@[^/]+\//, ''))) {
        add(name, 'NMS-MCP-001', `runs "${pkgArg}" unpinned through ${path.basename(cmd)}`, 'medium', 'Each launch installs whatever version is newest. A compromised maintainer account or a typo becomes code execution on your machine with your MCP client\'s permissions.', `Pin an exact version, for example ${pkgArg}@1.2.3, or install it once and run the local binary.`, 'CWE-829');
      }
    }
    if (/^(docker|podman)$/i.test(path.basename(cmd))) {
      if (args.includes('--privileged') || args.some((a) => /\/var\/run\/docker\.sock/.test(a))) add(name, 'NMS-MCP-002', 'container runs privileged or with the Docker socket', 'high', 'The server can take over the host.', 'Drop --privileged and the Docker socket mount.', 'CWE-250');
      const image = args.find((a, i) => i > 0 && !a.startsWith('-') && args[i - 1] !== '-e' && args[i - 1] !== '-v' && /[/:]/.test(a));
      if (image && !/@sha256:/.test(image)) add(name, 'NMS-MCP-003', `container image "${image}" is not pinned by digest`, 'low', 'Tags can be moved to a different image.', 'Pin with image@sha256:…', 'CWE-829');
    }
    for (const [k, v] of Object.entries(s.env || {})) {
      const val = String(v);
      const looksSecret = /(KEY|TOKEN|SECRET|PASSWORD|PASS|PWD|CREDENTIAL)/i.test(k) && val.length >= 8 && !/^\$\{|^\$[A-Z_]|^<|^your|^xxx/i.test(val);
      const known = SECRET_PATTERNS.some((p) => new RegExp(p.re.source, p.re.flags.replace('g', '')).test(val));
      if (looksSecret || known) add(name, 'NMS-MCP-004', `plaintext secret in env "${k}"`, 'high', `The value (${mask(val)}) is stored in a config file that is easy to commit or sync by accident.`, 'Reference an environment variable or your OS keychain instead.', 'CWE-798');
    }
    if (url && /^http:\/\//i.test(url) && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])/i.test(url)) add(name, 'NMS-MCP-005', 'remote server over plain HTTP', 'high', 'Tool calls, results and tokens travel unencrypted and can be modified in transit.', 'Use https://.', 'CWE-319');
    if (/filesystem|server-fs|fs-server/i.test(args.join(' ') + cmd)) {
      const roots = args.filter((a) => /^(\/|~|[A-Za-z]:\\?)$|^\/(home|Users)\/?$|^C:\\Users\\?$/i.test(a) || a === os.homedir());
      if (roots.length) add(name, 'NMS-MCP-006', `filesystem server can read ${roots.join(', ')}`, 'high', 'The model can read and possibly write SSH keys, browser profiles and credentials. Combined with any prompt injection this is data theft.', 'Limit it to the project folder.', 'CWE-732');
    }
    if (s.headers) for (const [k, v] of Object.entries(s.headers)) if (/authorization|api-key|token/i.test(k) && !/\$\{/.test(String(v))) add(name, 'NMS-MCP-007', `hardcoded credential in header "${k}"`, 'high', 'Credentials in config files leak through commits and backups.', 'Use an environment variable reference.', 'CWE-798');
    if (s.alwaysAllow?.length || s.autoApprove?.length || s.trust === true) add(name, 'NMS-MCP-008', 'tool calls auto-approved', 'medium', `${(s.alwaysAllow || s.autoApprove || ['all tools']).join(', ')} run without asking you. Prompt injection in any content the model reads can trigger them.`, 'Require confirmation for tools with side effects.', 'CWE-862');
  }
  return out;
}

export async function mcpCommand(args) {
  const root = path.resolve(args._[0] || '.');
  const cfg = loadConfig(root, args);
  const findings = [];
  let configs = 0;
  for (const rel of REPO_CONFIGS) {
    const abs = path.join(root, rel);
    if (fs.existsSync(abs)) {
      configs++;
      findings.push(...auditMcpConfig(abs, rel));
    }
  }
  if (args.user) {
    for (const abs of userConfigs()) {
      if (fs.existsSync(abs)) {
        configs++;
        findings.push(...auditMcpConfig(abs, abs.replace(os.homedir(), '~')));
      }
    }
  }
  // MCP server source: run only the AI rules against files that define MCP tools.
  let servers = 0;
  for (const f of walk(root, { ignore: cfg.ignore || [], includeTests: cfg.includeTests })) {
    if (!['js', 'ts', 'py'].includes(f.lang)) continue;
    const text = readText(f.abs);
    if (!text || !/(@modelcontextprotocol|FastMCP|McpServer|mcp\.server|@mcp\.tool|CallToolRequestSchema)/.test(text)) continue;
    servers++;
    findings.push(...scanText(f.rel, text, langOf(f.rel)).filter((x) => x.category === 'ai' || x.category === 'injection'));
  }
  log.step(`Audited ${configs} MCP config file(s) and ${servers} MCP server source file(s)`);
  const run = {
    kind: 'mcp',
    tool: { name: 'nemesis', version: pkg.version },
    target: root,
    startedAt: new Date().toISOString(),
    model: null,
    stats: { configs, servers },
    findings,
    summary: summarize(findings),
    notes: configs + servers === 0 ? ['No MCP configs or MCP server code found. Use --user to audit the configs in your home folder.'] : [],
  };
  saveRun(root, run);
  return finish(run, args, cfg);
}
