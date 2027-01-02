import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { SEVERITY_ORDER } from './util/log.js';

// Settings resolve in this order, highest first:
// command-line flag > environment variable > project .nemesis.json > global ~/.nemesis/config.json > default.
// A project file cannot change the model provider's base URL or key variable:
// a cloned repository must not be able to redirect your API key elsewhere.

export const DEFAULTS = {
  provider: 'auto',
  model: '',
  baseUrl: '',
  failOn: 'high',
  verify: true,
  consensus: true,
  maxVerify: 60,
  concurrency: 4,
  ignore: [],
  includeTests: false,
  testCommand: '',
  offline: false,
  minConfidence: 0.6,
  redteam: {},
};

const PROJECT_LOCKED = new Set(['baseUrl', 'apiKeyEnv', 'provider']);

export const GLOBAL_DIR = path.join(os.homedir(), '.nemesis');

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw new Error(`could not read ${file}: ${e.message}`);
  }
}

export function loadConfig(root, flags = {}) {
  const global = readJson(path.join(GLOBAL_DIR, 'config.json')) || {};
  const projectRaw = readJson(path.join(root, '.nemesis.json')) || {};
  const project = {};
  const dropped = [];
  for (const [k, v] of Object.entries(projectRaw)) {
    if (PROJECT_LOCKED.has(k)) dropped.push(k);
    else project[k] = v;
  }
  const env = {};
  if (process.env.NEMESIS_PROVIDER) env.provider = process.env.NEMESIS_PROVIDER;
  if (process.env.NEMESIS_MODEL) env.model = process.env.NEMESIS_MODEL;
  if (process.env.NEMESIS_BASE_URL) env.baseUrl = process.env.NEMESIS_BASE_URL;
  if (process.env.NEMESIS_FAIL_ON) env.failOn = process.env.NEMESIS_FAIL_ON;
  if (process.env.NEMESIS_OFFLINE) env.offline = truthy(process.env.NEMESIS_OFFLINE);

  const cli = {};
  for (const k of ['provider', 'model', 'baseUrl', 'failOn', 'testCommand', 'maxVerify', 'concurrency', 'minConfidence']) {
    if (flags[k] !== undefined) cli[k] = flags[k];
  }
  if (flags.test !== undefined) cli.testCommand = flags.test;
  if (flags.verify !== undefined) cli.verify = !!flags.verify;
  if (flags.consensus !== undefined) cli.consensus = !!flags.consensus;
  if (flags.offline !== undefined) cli.offline = !!flags.offline;
  if (flags.includeTests !== undefined) cli.includeTests = !!flags.includeTests;
  if (flags.ignore) cli.ignore = [].concat(project.ignore || [], flags.ignore);

  const cfg = { ...DEFAULTS, ...global, ...project, ...env, ...cli };
  cfg.failOn = String(cfg.failOn).toLowerCase();
  if (cfg.failOn !== 'none' && !SEVERITY_ORDER.includes(cfg.failOn)) {
    throw new Error(`fail-on must be one of ${SEVERITY_ORDER.join(', ')} or none, not "${cfg.failOn}"`);
  }
  cfg.maxVerify = Number(cfg.maxVerify);
  cfg.concurrency = Math.max(1, Math.min(16, Number(cfg.concurrency) || 4));
  cfg.minConfidence = Number(cfg.minConfidence);
  cfg._droppedProjectKeys = dropped;
  return cfg;
}

export function saveGlobal(patch) {
  fs.mkdirSync(GLOBAL_DIR, { recursive: true });
  const file = path.join(GLOBAL_DIR, 'config.json');
  const cur = readJson(file) || {};
  const next = { ...cur, ...patch };
  fs.writeFileSync(file, JSON.stringify(next, null, 2) + '\n', { mode: 0o600 });
  return next;
}

function truthy(v) {
  return !['', '0', 'false', 'no', 'off'].includes(String(v).toLowerCase());
}
