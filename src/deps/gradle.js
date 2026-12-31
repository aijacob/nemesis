// Libraries of Android, Kotlin and Java projects built with Gradle. A lockfile names everything that ends up in the app.
// Without one, the build files and version catalogs still name what the project asked for itself.
import fs from 'node:fs';
import path from 'node:path';
import { walk } from '../util/fs.js';

const PART = String.raw`[A-Za-z0-9][\w.-]{0,120}`;
const WORD = String.raw`(?<![\w$])([A-Za-z]\w{0,80})`; // limits keep a hostile file from slowing this down
const GAP = String.raw`[ \t]{0,40}`;
const TEST_CONFIG = /^(?:test|androidTest|benchmark|screenshotTest|lint|detekt|ktlint|jacoco)/i;
const DEV_CONFIG = /^(?:test|androidTest|classpath|kapt|ksp|annotationProcessor|benchmark|lint|detekt|ktlint|jacoco)|(?:Test|AndroidTest)(?:Implementation|Api|CompileOnly|RuntimeOnly)$/;
export const isGradleLock = (rel) => /(?:^|\/)(?:buildscript-)?gradle\.lockfile$|(?:^|\/)gradle\/dependency-locks\/[^/]+\.lockfile$/.test(rel);
const isBuildFile = (rel) => /\.gradle(?:\.kts)?$/.test(rel);
const isCatalog = (rel) => /\.versions\.toml$/.test(rel);

export function parseGradleLock(text) {
  const out = [];
  for (const raw of text.split(/\r?\n/)) {
    const [coordinate, configs = ''] = raw.trim().split('=');
    const [group, artifact, version, more] = coordinate.split(':');
    if (!version || more !== undefined || coordinate.startsWith('#')) continue;
    const used = configs.split(',').filter(Boolean);
    out.push({ name: `${group}:${artifact}`, version, ecosystem: 'Maven', direct: false, dev: used.length > 0 && used.every((c) => TEST_CONFIG.test(c) || /(?:Unit|Android)Test/.test(c)) });
  }
  return out;
}

/** { pkgs, notes } from the build files, for modules that have no lockfile. `locked` is what the lockfiles already name. */
export function gradleDeclared(root, cfg = {}, locked = []) {
  const files = [];
  for (const f of walk(root, { ignore: cfg.ignore || [], includeTests: cfg.includeTests })) {
    if (files.length < 2000 && (isBuildFile(f.rel) || isCatalog(f.rel) || /(?:^|\/)gradle\.properties$/.test(f.rel))) files.push({ rel: f.rel, text: withoutComments(fs.readFileSync(f.abs, 'utf8'), f.rel) });
  }
  const builds = files.filter((f) => isBuildFile(f.rel));
  if (!builds.length) return { pkgs: [], notes: [] };
  const names = new Map();
  for (const f of files) if (!isCatalog(f.rel)) readNames(f, names);
  const found = [...files.filter((f) => isCatalog(f.rel)).flatMap(fromCatalog), ...builds.flatMap((f) => fromBuild(f, names))];

  const pkgs = new Map();
  const moving = new Set();
  const inLock = new Map(locked.filter((p) => p.ecosystem === 'Maven').map((p) => [p.name, p]));
  for (const p of found) {
    if (inLock.has(p.name)) {
      inLock.get(p.name).direct = true;
      continue;
    }
    if (/\+$|^latest\.|[[\](),]/.test(p.version || '')) {
      moving.add(`${p.name}:${p.version}`);
      continue;
    }
    if (!p.version || !/^\d/.test(p.version)) continue;
    const k = `${p.name}@${p.version}`;
    const seen = pkgs.get(k);
    if (!seen) pkgs.set(k, { name: p.name, version: p.version, ecosystem: 'Maven', direct: true, dev: p.dev, file: p.file });
    else if (!p.dev) seen.dev = false;
  }
  const notes = [];
  if (pkgs.size && !inLock.size) notes.push(`Gradle has no lockfile here, so only the ${pkgs.size} librar${pkgs.size === 1 ? 'y' : 'ies'} named in the build files were checked, not what they pull in. Turn on dependency locking and run: gradle dependencies --write-locks`);
  if (moving.size) notes.push(`Not checked, because the version can change with every build: ${[...moving].slice(0, 8).join(', ')}${moving.size > 8 ? ` and ${moving.size - 8} more` : ''}. Name one version.`);
  return { pkgs: [...pkgs.values()], notes };
}

function withoutComments(text, rel) {
  if (/\.(?:toml|properties)$/.test(rel)) return text.split('\n').map((l) => (/^\s*#/.test(l) ? '' : l)).join('\n');
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < text.length && text[j] !== c && text[j] !== '\n') j += text[j] === '\\' ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j;
    } else if (c === '/' && text[i + 1] === '/') {
      const z = text.indexOf('\n', i);
      if (z < 0) break;
      i = z - 1;
    } else if (c === '/' && text[i + 1] === '*') {
      const z = text.indexOf('*/', i + 2);
      if (z < 0) break;
      i = z + 1;
      out += ' ';
    } else out += c;
  }
  return out;
}

// Versions are often kept under a name: val room = "2.6.1", ext.room = '2.6.1', room=2.6.1 or [room: '2.6.1'].
function readNames({ rel, text }, names) {
  const found = rel.endsWith('.properties') ? text.matchAll(/^[ \t]{0,40}([\w.-]{1,120})[ \t]{0,40}[=:][ \t]{0,40}(\d[\w.+-]{0,60})[ \t\r]{0,40}$/gm) : text.matchAll(/(?<!\w)([A-Za-z_]\w{0,80})["']?\]?[ \t]{0,40}(?:=|:|by extra\()[ \t]{0,40}["'](\d[\w.+-]{0,60})["']/g);
  for (const m of found) {
    const name = m[1].split('.').pop();
    // Two values for one name would be a guess.
    names.set(name, names.has(name) && names.get(name) !== m[2] ? null : m[2]);
  }
}

function resolve(version, names) {
  if (!version.includes('$')) return version;
  const m = /^\$\{?([\w.]+)\}?$/.exec(version);
  return (m && names.get(m[1].split('.').pop())) || undefined;
}

function fromBuild({ rel, text }, names) {
  const out = [];
  const short = new RegExp(String.raw`${WORD}${GAP}\(?${GAP}(?:(?:enforcedPlatform|platform|kotlin|dependencies\.create)${GAP}\(${GAP})?(["'])(${PART}):(${PART}):([^"':@\s]{1,80})(?::[\w.-]{0,80})?(?:@\w{1,20})?\2`, 'g');
  for (const m of text.matchAll(short)) out.push({ name: `${m[3]}:${m[4]}`, version: resolve(m[5], names), dev: DEV_CONFIG.test(m[1]), file: rel });
  const field = (name) => String.raw`${name}${GAP}[:=]${GAP}["'](${PART})["']${GAP},\s{0,40}`;
  const long = new RegExp(String.raw`${WORD}${GAP}\(?\s{0,40}\[?${field('group')}${field('name')}version${GAP}[:=]${GAP}(?:["']([^"'\s]{1,80})["']|([\w.]{1,80}))`, 'g');
  for (const m of text.matchAll(long)) out.push({ name: `${m[2]}:${m[3]}`, version: m[4] ? resolve(m[4], names) : names.get(m[5].split('.').pop()) || undefined, dev: DEV_CONFIG.test(m[1]), file: rel });
  return out;
}

// gradle/libs.versions.toml: [versions] and [libraries], each entry on one line as Gradle writes them.
function fromCatalog({ rel, text }) {
  const versions = new Map();
  const out = [];
  let section = '';
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    const head = /^\[([\w.-]+)\]/.exec(line);
    if (head) {
      section = head[1];
      continue;
    }
    const eq = line.indexOf('=');
    if (eq < 1 || line.length > 1000) continue;
    const key = line.slice(0, eq).trim().replace(/^["']|["']$/g, '');
    const value = line.slice(eq + 1).trim();
    const field = (name) => new RegExp(String.raw`(?:^|[{,\s])${name}\s*=\s*["']([^"']{1,200})["']`).exec(value)?.[1];
    if (section === 'versions') versions.set(key, /^["']/.test(value) ? value.slice(1).split(/["']/)[0] : field('strictly') || field('require') || field('prefer'));
    else if (section === 'libraries') {
      const whole = /^["']([^"']+)["']/.exec(value)?.[1].split(':');
      const module = whole ? `${whole[0]}:${whole[1]}` : field('module') || (field('group') && field('name') && `${field('group')}:${field('name')}`);
      if (module && /^[^:\s]+:[^:\s]+$/.test(module)) out.push({ name: module, version: whole ? whole[2] : undefined, inline: whole ? undefined : field('version') || field('strictly') || field('require'), ref: whole ? undefined : field(String.raw`version\.ref`) || field('ref'), dev: false, file: rel });
    }
  }
  return out.map(({ inline, ref, ...p }) => ({ ...p, version: p.version || inline || (ref && versions.get(ref)) || undefined }));
}
