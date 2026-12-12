import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_IGNORES = [
  '.git', 'node_modules', 'bower_components', 'vendor', 'dist', 'build', 'out', '.next', '.nuxt',
  '.svelte-kit', 'coverage', '.nyc_output', '__pycache__', '.venv', 'venv', 'env', '.tox', '.mypy_cache',
  '.pytest_cache', 'target', '.gradle', '.idea', '.vscode-test', '.terraform', '.nemesis', '.cache',
  '.turbo', '.parcel-cache', 'Pods', 'DerivedData',
];

const BINARY_EXT = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tiff', '.psd', '.pdf', '.zip', '.gz', '.tgz',
  '.bz2', '.xz', '.7z', '.rar', '.jar', '.war', '.class', '.exe', '.dll', '.so', '.dylib', '.o', '.a',
  '.wasm', '.mp3', '.mp4', '.mov', '.avi', '.webm', '.wav', '.ogg', '.flac', '.ttf', '.otf', '.woff',
  '.woff2', '.eot', '.bin', '.dat', '.db', '.sqlite', '.pyc', '.pickle', '.pkl', '.pt', '.onnx', '.h5',
  '.safetensors', '.lock.bin', '.svgz', '.heic', '.avif', '.glb', '.fbx', '.blend', '.unitypackage',
]);

export const LANG_BY_EXT = {
  '.js': 'js', '.mjs': 'js', '.cjs': 'js', '.jsx': 'js',
  '.ts': 'ts', '.mts': 'ts', '.cts': 'ts', '.tsx': 'ts',
  '.vue': 'js', '.svelte': 'js', '.astro': 'js',
  '.py': 'py', '.pyw': 'py', '.ipynb': 'py',
  '.php': 'php', '.phtml': 'php',
  '.rb': 'rb', '.erb': 'rb',
  '.go': 'go',
  '.java': 'java', '.kt': 'kotlin', '.kts': 'kotlin', '.scala': 'scala',
  '.cs': 'cs',
  '.rs': 'rust',
  '.c': 'c', '.h': 'c', '.cpp': 'cpp', '.cc': 'cpp', '.hpp': 'cpp',
  '.swift': 'swift',
  '.dart': 'dart',
  '.sh': 'shell', '.bash': 'shell', '.zsh': 'shell', '.ps1': 'powershell',
  '.html': 'html', '.htm': 'html',
  '.yml': 'yaml', '.yaml': 'yaml',
  '.json': 'json', '.jsonc': 'json',
  '.toml': 'toml', '.ini': 'ini', '.cfg': 'ini', '.conf': 'ini',
  '.env': 'env',
  '.tf': 'terraform', '.hcl': 'terraform',
  '.sql': 'sql',
  '.xml': 'xml',
  '.md': 'markdown', '.mdx': 'markdown',
  '.dockerfile': 'docker',
};

export function langOf(file) {
  const base = path.basename(file).toLowerCase();
  if (base === 'dockerfile' || base.startsWith('dockerfile.')) return 'docker';
  if (base === '.env' || base.startsWith('.env.')) return 'env';
  if (base === 'makefile') return 'make';
  return LANG_BY_EXT[path.extname(base)] || null;
}

// Minimal .gitignore support: plain names, dir/, *.ext, path/prefix and ! negation is ignored.
function loadGitignore(root) {
  const f = path.join(root, '.gitignore');
  const rules = [];
  try {
    for (const raw of fs.readFileSync(f, 'utf8').split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith('#') || line.startsWith('!')) continue;
      rules.push(globToRegex(line.replace(/^\//, '').replace(/\/$/, '')));
    }
  } catch {
    /* no .gitignore */
  }
  return rules;
}

export function globToRegex(glob) {
  const g = glob.replace(/\\/g, '/');
  let re = '';
  for (let i = 0; i < g.length; i++) {
    const ch = g[i];
    if (ch === '*') {
      if (g[i + 1] === '*') {
        re += '.*';
        i++;
        if (g[i + 1] === '/') i++;
      } else re += '[^/]*';
    } else if (ch === '?') re += '[^/]';
    else if ('.+^$(){}|[]'.includes(ch)) re += '\\' + ch;
    else re += ch;
  }
  return g.includes('/') ? new RegExp(`^${re}(?:/|$)`) : new RegExp(`(?:^|/)${re}(?:/|$)`);
}

export function* walk(root, { ignore = [], maxFileBytes = 1024 * 1024, includeTests = true } = {}) {
  const ignoreNames = new Set(DEFAULT_IGNORES);
  const globRules = [...loadGitignore(root), ...ignore.map(globToRegex)];
  const stack = [''];
  const seen = new Set();
  while (stack.length) {
    const rel = stack.pop();
    const abs = path.join(root, rel);
    let entries;
    try {
      const real = fs.realpathSync(abs);
      if (seen.has(real)) continue;
      seen.add(real);
      entries = fs.readdirSync(abs, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      const childRel = rel ? `${rel}/${e.name}` : e.name;
      if (e.isSymbolicLink()) continue; // never follow links out of the repo
      if (e.isDirectory()) {
        if (ignoreNames.has(e.name)) continue;
        if (globRules.some((r) => r.test(childRel))) continue;
        if (!includeTests && /(^|\/)(tests?|__tests__|spec|fixtures?)$/i.test(childRel)) continue;
        stack.push(childRel);
      } else if (e.isFile()) {
        if (globRules.some((r) => r.test(childRel))) continue;
        const ext = path.extname(e.name).toLowerCase();
        if (BINARY_EXT.has(ext)) continue;
        if (/\.min\.(js|css)$/i.test(e.name) || /\.map$/i.test(e.name)) continue;
        if (!includeTests && /(\.|_)(test|spec)\.[a-z]+$/i.test(e.name)) continue;
        let size = 0;
        try {
          size = fs.statSync(path.join(root, childRel)).size;
        } catch {
          continue;
        }
        if (size > maxFileBytes || size === 0) continue;
        yield { rel: childRel, abs: path.join(root, childRel), size, lang: langOf(e.name) };
      }
    }
  }
}

export function readText(abs) {
  const buf = fs.readFileSync(abs);
  // Treat as binary if a NUL appears in the first 8 KB.
  const head = buf.subarray(0, 8192);
  if (head.includes(0)) return null;
  return buf.toString('utf8');
}

// Resolve a repo-relative path and refuse anything that escapes the root.
export function safeJoin(root, rel) {
  const rootAbs = path.resolve(root);
  const target = path.resolve(rootAbs, rel);
  const relCheck = path.relative(rootAbs, target);
  if (relCheck.startsWith('..') || path.isAbsolute(relCheck)) {
    throw new Error(`path escapes the repository: ${rel}`);
  }
  return target;
}

export function ensureDir(d) {
  fs.mkdirSync(d, { recursive: true });
  return d;
}

export function writeFileAtomic(file, data) {
  ensureDir(path.dirname(file));
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, data);
  fs.renameSync(tmp, file);
}

export function toPosix(p) {
  return p.split(path.sep).join('/');
}
