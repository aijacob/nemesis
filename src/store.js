import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { ensureDir, writeFileAtomic } from './util/fs.js';

// Results live in <repo>/.nemesis/. runs/ is local history (gitignored);
// suppressions.json is meant to be committed so the team shares triage.

export function storeDir(root) {
  return path.join(root, '.nemesis');
}

function ensureStore(root) {
  const dir = ensureDir(storeDir(root));
  const gi = path.join(dir, '.gitignore');
  if (!fs.existsSync(gi)) fs.writeFileSync(gi, 'runs/\ncache/\n');
  return dir;
}

export function saveRun(root, run) {
  const dir = ensureDir(path.join(ensureStore(root), 'runs'));
  const id = run.id || `${new Date().toISOString().replace(/[:.]/g, '-')}-${run.kind}-${crypto.randomBytes(3).toString('hex')}`;
  run.id = id;
  writeFileAtomic(path.join(dir, `${id}.json`), JSON.stringify(run, null, 2));
  return id;
}

export function listRuns(root) {
  const dir = path.join(storeDir(root), 'runs');
  let names = [];
  try {
    names = fs.readdirSync(dir).filter((n) => n.endsWith('.json'));
  } catch {
    return [];
  }
  return names
    .sort()
    .reverse()
    .map((n) => {
      try {
        const r = JSON.parse(fs.readFileSync(path.join(dir, n), 'utf8'));
        return { id: r.id, kind: r.kind, startedAt: r.startedAt, summary: r.summary, target: r.target };
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}

export function loadRun(root, id) {
  if (!/^[\w.-]+$/.test(id)) throw new Error('bad run id');
  const dir = path.join(storeDir(root), 'runs');
  if (id === 'latest') {
    const runs = listRuns(root);
    if (!runs.length) return null;
    id = runs[0].id;
  }
  try {
    return JSON.parse(fs.readFileSync(path.join(dir, `${id}.json`), 'utf8'));
  } catch {
    return null;
  }
}

export function latestRun(root, kind) {
  const r = listRuns(root).find((x) => !kind || x.kind === kind);
  return r ? loadRun(root, r.id) : null;
}

export function loadSuppressions(root) {
  try {
    const j = JSON.parse(fs.readFileSync(path.join(storeDir(root), 'suppressions.json'), 'utf8'));
    return Array.isArray(j.suppressions) ? j.suppressions : [];
  } catch {
    return [];
  }
}

export function suppressedSet(root) {
  const now = Date.now();
  return new Set(loadSuppressions(root).filter((s) => !s.expires || Date.parse(s.expires) > now).map((s) => s.fingerprint));
}

export function addSuppression(root, { fingerprint, reason, ruleId, file, expires, by }) {
  if (!/^[0-9a-f]{16}$/.test(fingerprint)) throw new Error('fingerprint must be 16 hex characters');
  if (!reason || String(reason).trim().length < 3) throw new Error('a suppression needs a reason');
  const list = loadSuppressions(root).filter((s) => s.fingerprint !== fingerprint);
  list.push({ fingerprint, ruleId, file, reason: String(reason).slice(0, 500), by: by || process.env.USER || process.env.USERNAME || 'unknown', at: new Date().toISOString(), ...(expires ? { expires } : {}) });
  ensureStore(root);
  writeFileAtomic(path.join(storeDir(root), 'suppressions.json'), JSON.stringify({ version: 1, suppressions: list }, null, 2) + '\n');
  return list.length;
}

export function removeSuppression(root, fingerprint) {
  const list = loadSuppressions(root);
  const next = list.filter((s) => s.fingerprint !== fingerprint);
  writeFileAtomic(path.join(storeDir(root), 'suppressions.json'), JSON.stringify({ version: 1, suppressions: next }, null, 2) + '\n');
  return list.length - next.length;
}

export function summarize(findings) {
  const s = { total: findings.length, critical: 0, high: 0, medium: 0, low: 0, info: 0, confirmed: 0, false_positive: 0, uncertain: 0, disputed: 0, unverified: 0 };
  for (const f of findings) {
    s[f.severity] = (s[f.severity] || 0) + 1;
    s[f.status] = (s[f.status] || 0) + 1;
  }
  return s;
}
