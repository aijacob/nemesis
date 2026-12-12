import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
export const BIN = path.join(ROOT, 'bin', 'nemesis.js');
export const FIXTURE = path.join(ROOT, 'test', 'fixtures', 'vuln-app');

export function tmpdir(prefix = 'nemesis-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

export function copyDir(src, dst) {
  fs.cpSync(src, dst, { recursive: true });
  return dst;
}

// Run the CLI in a child process with a clean, isolated environment.
export function cli(args, { cwd = ROOT, env = {} } = {}) {
  const clean = { PATH: process.env.PATH, HOME: env.HOME || tmpdir('nemesis-home-'), USERPROFILE: env.HOME, NO_COLOR: '1', SystemRoot: process.env.SystemRoot };
  const r = spawnSync(process.execPath, [BIN, ...args], { cwd, env: { ...clean, ...env }, encoding: 'utf8', timeout: 120000 });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}

// Async variant: needed when the test process itself serves the mock model
// (spawnSync would block the event loop and deadlock against the child).
export function cliAsync(args, { cwd = ROOT, env = {} } = {}) {
  const home = env.HOME || tmpdir('nemesis-home-');
  const clean = { PATH: process.env.PATH, HOME: home, USERPROFILE: home, NO_COLOR: '1', SystemRoot: process.env.SystemRoot };
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [BIN, ...args], { cwd, env: { ...clean, ...env } });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d));
    child.stderr.on('data', (d) => (stderr += d));
    const t = setTimeout(() => child.kill('SIGKILL'), 120000);
    child.on('close', (code) => {
      clearTimeout(t);
      resolve({ code, stdout, stderr });
    });
  });
}

export function git(cwd, ...args) {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr}`);
  return r.stdout.trim();
}

// Build credential-shaped strings at runtime so no real-looking secret is ever committed.
export const fake = {
  github: () => 'gh' + 'p_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8',
  anthropic: () => 'sk-' + 'ant-' + 'api03-' + 'x'.repeat(8) + 'Yz12AbCdEfGh34',
  aws: () => 'AK' + 'IA' + 'Q3EXAMPLEZ7KD2LP',
};
