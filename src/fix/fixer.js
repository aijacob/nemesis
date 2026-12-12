import fs from 'node:fs';
import path from 'node:path';
import { readText, safeJoin, langOf } from '../util/fs.js';
import { redact } from '../util/redact.js';
import { extractJson } from '../llm/providers.js';
import * as P from '../llm/prompts.js';
import { scanText } from '../scan/engine.js';
import { runShell } from '../util/proc.js';

export function detectTestCommand(root) {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
    const t = pkg.scripts?.test;
    if (t && !/no test specified/.test(t)) {
      if (fs.existsSync(path.join(root, 'pnpm-lock.yaml'))) return 'pnpm test';
      if (fs.existsSync(path.join(root, 'yarn.lock'))) return 'yarn test';
      return 'npm test';
    }
  } catch {
    /* not node */
  }
  if (['pytest.ini', 'conftest.py', 'tox.ini'].some((f) => fs.existsSync(path.join(root, f)))) return 'pytest -q';
  try {
    if (/\[tool\.pytest/.test(fs.readFileSync(path.join(root, 'pyproject.toml'), 'utf8'))) return 'pytest -q';
  } catch {
    /* no pyproject */
  }
  if (fs.existsSync(path.join(root, 'go.mod'))) return 'go test ./...';
  if (fs.existsSync(path.join(root, 'Cargo.toml'))) return 'cargo test';
  if (fs.existsSync(path.join(root, 'composer.json')) && fs.existsSync(path.join(root, 'vendor/bin/phpunit'))) return 'vendor/bin/phpunit';
  return '';
}

// Validate and apply model-proposed search/replace edits. All-or-nothing.
export function applyEdits(root, edits, { allowedFiles } = {}) {
  if (!Array.isArray(edits) || !edits.length) throw new Error('the model proposed no edits');
  if (edits.length > 12) throw new Error('the model proposed too many edits for one finding');
  const originals = new Map();
  const next = new Map();
  for (const e of edits) {
    if (!e || typeof e.file !== 'string' || typeof e.search !== 'string' || typeof e.replace !== 'string') throw new Error('malformed edit');
    const rel = e.file.replace(/\\/g, '/').replace(/^\.\//, '');
    if (/(^|\/)\.git(\/|$)|(^|\/)\.nemesis(\/|$)|(^|\/)\.github\/workflows\//.test(rel)) throw new Error(`refusing to edit protected path ${rel}`);
    if (allowedFiles && !allowedFiles.has(rel)) throw new Error(`edit touches a file outside the finding's scope: ${rel}`);
    const abs = safeJoin(root, rel);
    if (!next.has(rel)) {
      const exists = fs.existsSync(abs);
      const cur = exists ? fs.readFileSync(abs, 'utf8') : '';
      originals.set(rel, exists ? cur : null);
      next.set(rel, cur);
    }
    const text = next.get(rel);
    if (e.search === '') {
      if (originals.get(rel) !== null) throw new Error(`empty search string for existing file ${rel}`);
      next.set(rel, e.replace);
      continue;
    }
    const count = text.split(e.search).length - 1;
    if (count === 0) throw new Error(`search text not found in ${rel}: ${JSON.stringify(e.search.slice(0, 80))}`);
    if (count > 1) throw new Error(`search text occurs ${count} times in ${rel}; it must be unique`);
    // Preserve the file's line endings.
    const crlf = text.includes('\r\n');
    const replacement = crlf ? e.replace.replace(/\r?\n/g, '\r\n') : e.replace;
    next.set(rel, text.replace(e.search, () => replacement));
  }
  for (const [rel, text] of next) fs.writeFileSync(safeJoin(root, rel), text);
  return {
    files: [...next.keys()],
    revert() {
      for (const [rel, orig] of originals) {
        const abs = safeJoin(root, rel);
        if (orig === null) fs.rmSync(abs, { force: true });
        else fs.writeFileSync(abs, orig);
      }
    },
  };
}

function countRule(root, rel, ruleId) {
  const text = readText(safeJoin(root, rel));
  if (text == null) return 0;
  return scanText(rel, text, langOf(rel)).filter((f) => f.ruleId === ruleId).length;
}

export async function proposeAndApply(root, finding, model, { testCommand, attempts = 2, log = () => {} }) {
  let previousError = '';
  const fileRaw = readText(safeJoin(root, finding.file));
  if (fileRaw == null) throw new Error(`cannot read ${finding.file}`);
  if (fileRaw.length > 200000) throw new Error(`${finding.file} is too large to fix automatically`);
  const before = countRule(root, finding.file, finding.ruleId);
  // Secrets are redacted in what the model sees; a fix that would need the secret value is never possible.
  const fileText = redact(fileRaw);
  if (fileText !== fileRaw && finding.category === 'secrets') {
    return { ok: false, reason: 'Hardcoded secrets need a human: rotate the credential, then move it to an environment variable or secret manager.' };
  }
  for (let i = 0; i < attempts; i++) {
    const tag = P.boundary();
    const text = await model.chat({
      system: P.fixSystem(tag),
      messages: [{ role: 'user', content: P.fixUser({ finding, fileText, file: finding.file, tag, previousError }) }],
      maxTokens: 4000,
    });
    const plan = extractJson(text);
    if (!plan) {
      previousError = 'Your reply was not valid JSON.';
      continue;
    }
    let applied;
    try {
      // Edits may touch the finding's file and, at most, other existing source files it needs.
      applied = applyEdits(root, plan.edits);
    } catch (e) {
      previousError = e.message;
      log(`  attempt ${i + 1}: ${e.message}`);
      continue;
    }
    const after = countRule(root, finding.file, finding.ruleId);
    const patternCleared = after < before;
    if (testCommand) {
      log(`  running tests: ${testCommand}`);
      const t = await runShell(testCommand, { cwd: root });
      if (t.code !== 0) {
        applied.revert();
        previousError = `The tests failed after your change:\n${t.output.slice(-3000)}`;
        log(`  attempt ${i + 1}: tests failed`);
        continue;
      }
    }
    return { ok: true, plan, files: applied.files, patternCleared, testsRan: !!testCommand, revert: applied.revert };
  }
  return { ok: false, reason: previousError || 'no usable fix' };
}
