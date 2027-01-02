import fs from 'node:fs';
import path from 'node:path';
import { walk } from '../util/fs.js';
import { isGradleLock, parseGradleLock } from './gradle.js';

// Lockfile and manifest parsers. Each returns [{ name, version, ecosystem, direct, dev, file, license }].
// OSV ecosystem names: npm, PyPI, Go, crates.io, Packagist, RubyGems, Maven, NuGet, Pub.

const LOCKFILES = {
  'package-lock.json': parseNpmLock,
  'npm-shrinkwrap.json': parseNpmLock,
  'yarn.lock': parseYarnLock,
  'pnpm-lock.yaml': parsePnpmLock,
  'requirements.txt': parseRequirements,
  'poetry.lock': parsePoetryLock,
  'Pipfile.lock': parsePipfileLock,
  'uv.lock': parsePoetryLock,
  'go.sum': parseGoSum,
  'Cargo.lock': parseCargoLock,
  'composer.lock': parseComposerLock,
  'Gemfile.lock': parseGemfileLock,
  'pubspec.lock': parsePubspecLock,
  'packages.lock.json': parseNugetLock,
};

export function findLockfiles(root, cfg = {}) {
  const out = [];
  for (const f of walk(root, { ignore: cfg.ignore || [], includeTests: cfg.includeTests, maxFileBytes: 50 * 1024 * 1024 })) {
    const base = path.basename(f.rel);
    if (LOCKFILES[base] || isGradleLock(f.rel) || /^requirements[-_.\w]*\.txt$/i.test(base)) out.push(f);
  }
  return out;
}

export function parseLockfile(abs, rel) {
  const base = path.basename(rel);
  const fn = LOCKFILES[base] || (isGradleLock(rel) ? parseGradleLock : null) || (/^requirements[-_.\w]*\.txt$/i.test(base) ? parseRequirements : null);
  if (!fn) return [];
  const text = fs.readFileSync(abs, 'utf8');
  const dir = path.dirname(abs);
  const pkgs = fn(text, { dir });
  return pkgs.map((p) => ({ ...p, file: rel }));
}

function parseNpmLock(text, { dir }) {
  const j = JSON.parse(text);
  const out = [];
  const rootPkg = j.packages?.[''] || {};
  const directNames = new Set([...Object.keys(rootPkg.dependencies || {}), ...Object.keys(rootPkg.devDependencies || {}), ...Object.keys(rootPkg.optionalDependencies || {})]);
  if (j.packages) {
    for (const [key, v] of Object.entries(j.packages)) {
      if (!key || !v.version || v.link) continue;
      const name = v.name || key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length);
      const nested = key.split('node_modules/').length > 2;
      out.push({ name, version: v.version, ecosystem: 'npm', direct: !nested && directNames.has(name), dev: !!v.dev, license: typeof v.license === 'string' ? v.license : undefined, resolved: v.resolved, integrity: !!v.integrity, installScript: v.hasInstallScript === true || undefined });
    }
  } else if (j.dependencies) {
    const visit = (deps, depth) => {
      for (const [name, v] of Object.entries(deps || {})) {
        if (v.version) out.push({ name, version: v.version, ecosystem: 'npm', direct: depth === 0, dev: !!v.dev, resolved: v.resolved });
        visit(v.dependencies, depth + 1);
      }
    };
    visit(j.dependencies, 0);
  }
  enrichNpmLicenses(out, dir);
  return out;
}

function enrichNpmLicenses(pkgs, dir) {
  for (const p of pkgs) {
    if (p.license) continue;
    try {
      const pj = JSON.parse(fs.readFileSync(path.join(dir, 'node_modules', p.name, 'package.json'), 'utf8'));
      p.license = typeof pj.license === 'string' ? pj.license : pj.license?.type;
    } catch {
      /* not installed */
    }
  }
}

function parseYarnLock(text) {
  const out = [];
  const blocks = text.split(/\n(?=\S)/);
  for (const b of blocks) {
    const head = b.split('\n')[0];
    if (!head || head.startsWith('#') || head.startsWith('__metadata')) continue;
    const first = head.replace(/:$/, '').split(',')[0].trim().replace(/^"|"$/g, '');
    const at = first.lastIndexOf('@');
    if (at <= 0) continue;
    const name = first.slice(0, at);
    const v = b.match(/\n\s+version:?\s+"?([^"\s]+)"?/);
    if (v) out.push({ name: name.replace(/@npm:.*$/, ''), version: v[1], ecosystem: 'npm', direct: false });
  }
  return dedupe(out);
}

function parsePnpmLock(text) {
  const out = [];
  // v6-v9 keys: "/name@1.2.3:" , "name@1.2.3:" , "/@scope/name@1.2.3(peer@x):" and older "/name/1.2.3:"
  const re = /^ {2}['"]?\/?((?:@[^/@\s]+\/)?[^/@\s(]+)[@/](\d[^:(\s'"]*)[^:]*['"]?:\s*$/gm;
  let m;
  while ((m = re.exec(text))) out.push({ name: m[1], version: m[2], ecosystem: 'npm', direct: false });
  const importers = text.match(/^importers:[\s\S]*?(?=^\S)/m)?.[0] || text.match(/^(?:dependencies|devDependencies):[\s\S]*?(?=^\S)/m)?.[0] || '';
  const directs = new Set([...importers.matchAll(/^\s{4,6}['"]?((?:@[^/\s]+\/)?[^:\s'"]+)['"]?:\s*$/gm)].map((x) => x[1]));
  for (const p of out) if (directs.has(p.name)) p.direct = true;
  return dedupe(out);
}

export function parseRequirements(text) {
  const out = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, '').trim();
    if (!line || line.startsWith('#') || line.startsWith('-')) continue;
    const m = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(===?|>=|~=|<=|>|<|!=)?\s*([0-9][^\s,;]*)?/);
    if (!m) continue;
    out.push({ name: m[1], version: m[2] === '==' || m[2] === '===' ? m[3] : undefined, constraint: m[2] ? `${m[2]}${m[3] || ''}` : '', ecosystem: 'PyPI', direct: true });
  }
  return out;
}

function parsePoetryLock(text) {
  const out = [];
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = block.match(/^name = "([^"]+)"/m)?.[1];
    const version = block.match(/^version = "([^"]+)"/m)?.[1];
    if (name && version) out.push({ name, version, ecosystem: 'PyPI', direct: false, dev: /category = "dev"/.test(block) });
  }
  return out;
}

function parsePipfileLock(text) {
  const j = JSON.parse(text);
  const out = [];
  for (const [section, dev] of [['default', false], ['develop', true]]) {
    for (const [name, v] of Object.entries(j[section] || {})) {
      const version = String(v.version || '').replace(/^==/, '');
      if (version) out.push({ name, version, ecosystem: 'PyPI', direct: true, dev });
    }
  }
  return out;
}

function parseGoSum(text) {
  const out = [];
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^(\S+)\s+(v[^\s/]+?)(?:\/go\.mod)?\s+h1:/);
    if (m) out.push({ name: m[1], version: m[2], ecosystem: 'Go', direct: false });
  }
  return dedupe(out);
}

function parseCargoLock(text) {
  const out = [];
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = block.match(/^name = "([^"]+)"/m)?.[1];
    const version = block.match(/^version = "([^"]+)"/m)?.[1];
    const fromRegistry = /^source = "registry\+/m.test(block);
    if (name && version && fromRegistry) out.push({ name, version, ecosystem: 'crates.io', direct: false });
  }
  return out;
}

function parseComposerLock(text) {
  const j = JSON.parse(text);
  const out = [];
  for (const [key, dev] of [['packages', false], ['packages-dev', true]]) {
    for (const p of j[key] || []) out.push({ name: p.name, version: String(p.version).replace(/^v/, ''), ecosystem: 'Packagist', direct: false, dev, license: (p.license || [])[0] });
  }
  return out;
}

function parseGemfileLock(text) {
  const out = [];
  const specs = text.match(/^ {2}specs:\n([\s\S]*?)(?:\n\S|\n\n)/m);
  if (!specs) return out;
  for (const m of specs[1].matchAll(/^ {4}([A-Za-z0-9._-]+) \(([^)\s]+)\)/gm)) out.push({ name: m[1], version: m[2], ecosystem: 'RubyGems', direct: false });
  return out;
}

function parsePubspecLock(text) {
  const out = [];
  for (const m of text.matchAll(/^ {2}([a-z0-9_]+):\n(?:[\s\S]*?)^ {4}version: "([^"]+)"/gm)) out.push({ name: m[1], version: m[2], ecosystem: 'Pub', direct: false });
  return out;
}

function parseNugetLock(text) {
  const j = JSON.parse(text);
  const out = [];
  for (const fw of Object.values(j.dependencies || {})) {
    for (const [name, v] of Object.entries(fw)) if (v.resolved) out.push({ name, version: v.resolved, ecosystem: 'NuGet', direct: v.type === 'Direct' });
  }
  return dedupe(out);
}

function dedupe(list) {
  const seen = new Map();
  for (const p of list) {
    const k = `${p.ecosystem}:${p.name}@${p.version}`;
    if (!seen.has(k)) seen.set(k, p);
    else if (p.direct) seen.get(k).direct = true;
  }
  return [...seen.values()];
}

// Direct dependency names from manifests (used for hallucination and typosquat checks).
export function directDependencies(root) {
  const out = [];
  try {
    const pj = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
    for (const k of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
      for (const [name, spec] of Object.entries(pj[k] || {})) {
        if (/^(?:file:|link:|workspace:|git\+|github:|https?:)/.test(String(spec))) continue;
        out.push({ name, ecosystem: 'npm', file: 'package.json', spec: String(spec) });
      }
    }
  } catch {
    /* none */
  }
  try {
    for (const p of parseRequirements(fs.readFileSync(path.join(root, 'requirements.txt'), 'utf8'))) out.push({ name: p.name, ecosystem: 'PyPI', file: 'requirements.txt', spec: p.constraint });
  } catch {
    /* none */
  }
  try {
    const py = fs.readFileSync(path.join(root, 'pyproject.toml'), 'utf8');
    const deps = py.match(/^dependencies\s*=\s*\[([\s\S]*?)\]/m)?.[1] || '';
    for (const m of deps.matchAll(/["']([A-Za-z0-9][A-Za-z0-9._-]*)/g)) out.push({ name: m[1], ecosystem: 'PyPI', file: 'pyproject.toml' });
  } catch {
    /* none */
  }
  return out;
}
