import { run } from './proc.js';

export async function git(cwd, args, opts = {}) {
  const r = await run('git', args, { cwd, ...opts });
  return r;
}

export async function isRepo(cwd) {
  try {
    const r = await git(cwd, ['rev-parse', '--is-inside-work-tree']);
    return r.code === 0 && r.stdout.trim() === 'true';
  } catch {
    return false;
  }
}

export async function currentBranch(cwd) {
  const r = await git(cwd, ['rev-parse', '--abbrev-ref', 'HEAD']);
  return r.stdout.trim();
}

export async function isClean(cwd) {
  const r = await git(cwd, ['status', '--porcelain', '--untracked-files=no']);
  return r.code === 0 && r.stdout.trim() === '';
}

export async function defaultBranch(cwd) {
  const r = await git(cwd, ['symbolic-ref', '--quiet', '--short', 'refs/remotes/origin/HEAD']);
  if (r.code === 0 && r.stdout.trim()) return r.stdout.trim().replace(/^origin\//, '');
  for (const b of ['main', 'master']) {
    const x = await git(cwd, ['rev-parse', '--verify', '--quiet', b]);
    if (x.code === 0) return b;
  }
  return currentBranch(cwd);
}

export async function remoteUrl(cwd, remote = 'origin') {
  const r = await git(cwd, ['remote', 'get-url', remote]);
  return r.code === 0 ? r.stdout.trim() : null;
}

export function parseGithubRemote(url) {
  if (!url) return null;
  const m = url.match(/github\.com[:/]([^/]+)\/([^/]+?)(?:\.git)?$/i);
  return m ? { owner: m[1], repo: m[2] } : null;
}

// Branch names come from finding fingerprints; still validate before use.
export function safeBranchName(name) {
  if (!/^[A-Za-z0-9._/-]{1,100}$/.test(name) || name.includes('..') || name.startsWith('-')) {
    throw new Error(`unsafe branch name: ${name}`);
  }
  return name;
}

export async function changedFiles(cwd, base) {
  const r = await git(cwd, ['diff', '--name-only', '--diff-filter=ACMR', `${base}...HEAD`]);
  if (r.code !== 0) return null;
  return r.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
}
