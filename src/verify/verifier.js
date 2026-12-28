import { readText, safeJoin, walk } from '../util/fs.js';
import { redact } from '../util/redact.js';
import { extractJson } from '../llm/providers.js';
import * as P from '../llm/prompts.js';
import { sevRank } from '../util/log.js';
import { fingerprint } from '../scan/engine.js';

const fileCache = new Map();

function fileLines(root, rel) {
  const key = `${root}\0${rel}`;
  if (!fileCache.has(key)) {
    const text = readText(safeJoin(root, rel));
    fileCache.set(key, text == null ? [] : redact(text).split(/\r?\n/));
  }
  return fileCache.get(key);
}

export function contextFor(root, finding, radius = 40) {
  const lines = fileLines(root, finding.file);
  const lo = Math.max(0, finding.line - 1 - radius);
  const hi = Math.min(lines.length, finding.line + radius);
  const width = String(hi).length;
  const ctx = lines
    .slice(lo, hi)
    .map((l, i) => {
      const n = lo + i + 1;
      return `${n === finding.line ? '>>' : '  '} ${String(n).padStart(width)} | ${l}`;
    })
    .join('\n');
  const header = lines.slice(0, Math.min(30, lo)).join('\n') || '(the context below starts at the top of the file)';
  return { context: ctx, header };
}

export async function pool(items, n, fn) {
  const out = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(n, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i], i);
    }
  });
  await Promise.all(workers);
  return out;
}

async function askJson(model, system, user, maxTokens = 1500) {
  for (let attempt = 0; attempt < 2; attempt++) {
    const text = await model.chat({ system, messages: [{ role: 'user', content: user }], maxTokens });
    const j = extractJson(text);
    if (j) return j;
  }
  return null;
}

export async function verifyFindings(root, findings, model, cfg, { onProgress } = {}) {
  const ranked = [...findings].sort((a, b) => sevRank(b.severity) - sevRank(a.severity) || b.confidence - a.confidence);
  const toVerify = ranked.slice(0, cfg.maxVerify);
  const skipped = ranked.slice(cfg.maxVerify);
  let done = 0;

  await pool(toVerify, cfg.concurrency, async (f) => {
    const tag = P.boundary();
    try {
      const { context, header } = contextFor(root, f);
      const v = await askJson(model, P.verifySystem(tag, f), P.verifyUser({ finding: f, context, header, tag }));
      if (!v || !['confirmed', 'false_positive', 'uncertain'].includes(v.verdict)) {
        f.status = 'uncertain';
        f.verification = { explanation: 'The model did not return a usable verdict.' };
      } else {
        f.status = v.verdict;
        f.verification = {
          explanation: String(v.explanation || ''),
          exploit: v.exploit || {},
          fix: String(v.fix || ''),
          confidence: clamp(v.confidence),
        };
        if (v.title) f.title = String(v.title).slice(0, 160);
        if (v.severity && sevRank(v.severity) >= 0 && f.status === 'confirmed') f.severity = String(v.severity);
        if (v.cwe && /^CWE-\d+$/.test(v.cwe)) f.cwe = v.cwe;
        if (f.status === 'confirmed' && f.verification.confidence < cfg.minConfidence) f.status = 'uncertain';

        // Consensus: a second, independent session tries to refute high and critical findings.
        if (cfg.consensus && f.status === 'confirmed' && sevRank(f.severity) >= sevRank('high')) {
          const tag2 = P.boundary();
          const { context: ctx2 } = contextFor(root, f, 60);
          const r = await askJson(model, P.refuteSystem(tag2, f), P.refuteUser({ finding: f, verdict: v, context: ctx2.replaceAll(tag, tag2), tag: tag2 }), 800);
          f.verification.consensus = r ? { refuted: !!r.refuted, reason: String(r.reason || ''), confidence: clamp(r.confidence) } : null;
          if (r && r.refuted && clamp(r.confidence) >= 0.6) f.status = 'disputed';
        }
      }
    } catch (e) {
      f.status = 'unverified';
      f.verification = { error: e.message };
    }
    done++;
    if (onProgress) onProgress(done, toVerify.length, f);
  });

  for (const f of skipped) f.status = 'unverified';
  return { verified: toVerify.length, skipped: skipped.length };
}

// Model-led review of high-risk files, for bugs no pattern describes.
const RISKY_PATH = /(route|controller|handler|api|auth|login|session|admin|upload|download|webhook|payment|checkout|server|middleware|mcp|tool|agent|graphql|resolver|view|endpoint)/i;
const CODE_LANGS = new Set(['js', 'ts', 'py', 'php', 'rb', 'go', 'java', 'kotlin', 'cs', 'rust']);

export function pickDeepFiles(root, cfg, findings, limit = 12) {
  const hit = new Map();
  for (const f of findings) hit.set(f.file, (hit.get(f.file) || 0) + sevRank(f.severity) + 1);
  const scored = [];
  for (const f of walk(root, { ignore: cfg.ignore || [], includeTests: false })) {
    if (!CODE_LANGS.has(f.lang)) continue;
    let s = hit.get(f.rel) || 0;
    if (RISKY_PATH.test(f.rel)) s += 3;
    if (f.size > 200 && f.size < 120000) s += 1;
    if (s > 0) scored.push({ rel: f.rel, score: s });
  }
  return scored.sort((a, b) => b.score - a.score).slice(0, limit).map((x) => x.rel);
}

export async function deepReview(root, files, model, cfg, { onProgress } = {}) {
  const out = [];
  let done = 0;
  await pool(files, Math.min(cfg.concurrency, 3), async (rel) => {
    const lines = fileLines(root, rel);
    for (let start = 0; start < lines.length; start += 350) {
      const chunk = lines.slice(start, start + 400);
      const numbered = chunk.map((l, i) => `${start + i + 1} | ${l}`).join('\n');
      const tag = P.boundary();
      try {
        const j = await askJson(model, P.deepReviewSystem(tag), P.deepReviewUser({ file: rel, numbered, tag }), 3000);
        for (const x of j?.findings || []) {
          const line = Math.max(1, Math.min(lines.length, Number(x.line) || start + 1));
          // Reject findings whose cited line is outside the chunk the model saw.
          if (line < start + 1 || line > start + chunk.length) continue;
          if (!['critical', 'high', 'medium', 'low'].includes(x.severity)) continue;
          const lineText = lines[line - 1] || '';
          out.push({
            id: fingerprint('NMS-DEEP', rel, `${x.title}|${lineText}`),
            ruleId: 'NMS-DEEP-001',
            title: String(x.title || 'Model-identified vulnerability').slice(0, 160),
            severity: x.severity,
            category: 'model-review',
            cwe: /^CWE-\d+$/.test(x.cwe || '') ? x.cwe : undefined,
            file: rel,
            line,
            column: 1,
            snippet: lineText.trim().slice(0, 300),
            confidence: clamp(x.confidence),
            source: 'model',
            status: clamp(x.confidence) >= cfg.minConfidence ? 'confirmed' : 'uncertain',
            verification: { explanation: String(x.explanation || ''), exploit: { scenario: String(x.exploit || '') }, fix: String(x.fix || ''), confidence: clamp(x.confidence) },
          });
        }
      } catch (e) {
        /* one bad chunk does not stop the review */
      }
    }
    done++;
    if (onProgress) onProgress(done, files.length);
  });
  // Model findings at high and above get the same independent refutation pass.
  if (cfg.consensus) {
    await pool(out.filter((f) => f.status === 'confirmed' && sevRank(f.severity) >= 3), cfg.concurrency, async (f) => {
      const tag = P.boundary();
      const { context } = contextFor(root, f, 60);
      try {
        const r = await askJson(model, P.refuteSystem(tag), P.refuteUser({ finding: f, verdict: { ...f.verification, title: f.title }, context, tag }), 800);
        f.verification.consensus = r ? { refuted: !!r.refuted, reason: String(r.reason || ''), confidence: clamp(r.confidence) } : null;
        if (r && r.refuted && clamp(r.confidence) >= 0.6) f.status = 'disputed';
      } catch {
        /* keep */
      }
    });
  }
  return out;
}

function clamp(x) {
  const n = Number(x);
  return Number.isFinite(n) ? Math.max(0, Math.min(1, n)) : 0.5;
}
