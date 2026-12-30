import fs from 'node:fs';
import path from 'node:path';
import { log } from '../util/log.js';
import pkg from '../version.js';

export const HELP = `nemesis ci init [--provider anthropic|openai] [--force]

Write .github/workflows/nemesis.yml: scan every pull request (changed files),
verify with your model, upload SARIF to GitHub code scanning, and comment a
summary on the PR. Add your model key as a repository secret.`;

export const INIT_HELP = `nemesis init   Create .nemesis.json with sensible defaults for this repository.`;

const WORKFLOW = (provider) => `name: NEMESIS security

on:
  pull_request:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false

      - uses: aijacob/nemesis@v${pkg.version}
        with:
          fail-on: high
          deps: true
          comment: true
        env:
          ${provider === 'openai' ? 'OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}' : 'ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}'}
`;

export async function ciCommand(args) {
  const sub = args._[0];
  if (sub !== 'init') {
    log.out(HELP);
    return sub ? 2 : 0;
  }
  const file = path.resolve('.github/workflows/nemesis.yml');
  if (fs.existsSync(file) && !args.force) throw new Error(`${path.relative(process.cwd(), file)} already exists (use --force to overwrite)`);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, WORKFLOW(args.provider || 'anthropic'));
  log.ok(`wrote ${path.relative(process.cwd(), file)}`);
  log.info(`Next: add ${args.provider === 'openai' ? 'OPENAI_API_KEY' : 'ANTHROPIC_API_KEY'} under Settings → Secrets and variables → Actions, then commit the workflow.`);
  log.info('Without a key the Action still runs the pattern and dependency checks (findings are marked unverified).');
  return 0;
}

export async function initCommand(args) {
  const file = path.resolve('.nemesis.json');
  if (fs.existsSync(file) && !args.force) throw new Error('.nemesis.json already exists (use --force to overwrite)');
  const cfg = {
    $schema: 'https://raw.githubusercontent.com/aijacob/nemesis/main/schema/nemesis.schema.json',
    failOn: 'high',
    verify: true,
    consensus: true,
    maxVerify: 60,
    includeTests: false,
    ignore: ['docs/**', '**/*.generated.*'],
    testCommand: '',
  };
  fs.writeFileSync(file, JSON.stringify(cfg, null, 2) + '\n');
  log.ok('wrote .nemesis.json');
  log.info('Model provider, base URL and keys are deliberately not settable here: a cloned repo must not be able to redirect your API key.');
  return 0;
}
