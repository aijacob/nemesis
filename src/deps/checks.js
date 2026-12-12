import { request } from '../util/net.js';

// ---------------- OSV.dev (free, no key) ----------------
export async function queryOsv(pkgs) {
  const withVersion = pkgs.filter((p) => p.version);
  const results = new Map();
  for (let i = 0; i < withVersion.length; i += 500) {
    const batch = withVersion.slice(i, i + 500);
    const res = await request('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: { queries: batch.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version })) },
      timeoutMs: 60000,
    });
    if (!res.ok) throw new Error(`OSV query failed (${res.status})`);
    (res.data.results || []).forEach((r, j) => {
      if (r.vulns?.length) results.set(key(batch[j]), r.vulns.map((v) => v.id));
    });
  }
  return results;
}

const detailCache = new Map();
export async function osvDetails(id) {
  if (detailCache.has(id)) return detailCache.get(id);
  const res = await request(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, { timeoutMs: 30000 });
  const d = res.ok ? res.data : { id };
  detailCache.set(id, d);
  return d;
}

export function key(p) {
  return `${p.ecosystem}:${p.name}@${p.version}`;
}

export function severityOf(vuln) {
  if (String(vuln.id).startsWith('MAL-')) return 'critical';
  const db = vuln.database_specific?.severity;
  if (db) {
    const s = String(db).toLowerCase();
    if (s === 'moderate') return 'medium';
    if (['critical', 'high', 'medium', 'low'].includes(s)) return s;
  }
  for (const s of vuln.severity || []) {
    const score = cvssScore(s.score);
    if (score != null) return score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low';
  }
  return 'medium';
}

// Base score from a CVSS v3.x vector string.
export function cvssScore(vector) {
  if (!vector || !/^CVSS:3\.[01]\//.test(vector)) {
    const n = Number(vector);
    return Number.isFinite(n) ? n : null;
  }
  const m = Object.fromEntries(vector.split('/').slice(1).map((x) => x.split(':')));
  const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[m.AV];
  const AC = { L: 0.77, H: 0.44 }[m.AC];
  const UI = { N: 0.85, R: 0.62 }[m.UI];
  const changed = m.S === 'C';
  const PR = { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 }[m.PR];
  const CIA = { H: 0.56, L: 0.22, N: 0 };
  const C = CIA[m.C], I = CIA[m.I], A = CIA[m.A];
  if ([AV, AC, UI, PR, C, I, A].some((x) => x === undefined)) return null;
  const iss = 1 - (1 - C) * (1 - I) * (1 - A);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  if (impact <= 0) return 0;
  const exploit = 8.22 * AV * AC * PR * UI;
  const raw = changed ? Math.min(1.08 * (impact + exploit), 10) : Math.min(impact + exploit, 10);
  return Math.ceil(raw * 10) / 10;
}

export function fixedVersions(vuln, pkg) {
  const out = new Set();
  for (const a of vuln.affected || []) {
    if (a.package?.name !== pkg.name) continue;
    for (const r of a.ranges || []) for (const e of r.events || []) if (e.fixed) out.add(e.fixed);
  }
  return [...out];
}

// ---------------- Registry existence (hallucinated packages / slopsquatting) ----------------
export async function existsInRegistry(dep) {
  const url =
    dep.ecosystem === 'npm'
      ? `https://registry.npmjs.org/${dep.name.startsWith('@') ? `@${encodeURIComponent(dep.name.slice(1))}` : encodeURIComponent(dep.name)}`
      : dep.ecosystem === 'PyPI'
        ? `https://pypi.org/pypi/${encodeURIComponent(dep.name)}/json`
        : null;
  if (!url) return { exists: true, unknown: true };
  const res = await request(url, { timeoutMs: 20000, maxBytes: 64 * 1024 * 1024, headers: { accept: 'application/json' } });
  if (res.status === 404) return { exists: false };
  if (!res.ok) return { exists: true, unknown: true };
  const d = res.data || {};
  let created = null;
  let downloadsHint = null;
  if (dep.ecosystem === 'npm') {
    created = d.time?.created || null;
    downloadsHint = Object.keys(d.versions || {}).length;
  } else {
    const rel = Object.values(d.releases || {}).flat().map((f) => f.upload_time_iso_8601).filter(Boolean).sort();
    created = rel[0] || null;
    downloadsHint = Object.keys(d.releases || {}).length;
  }
  return { exists: true, created, versions: downloadsHint };
}

// ---------------- Typosquatting ----------------
const POPULAR = {
  npm: 'react react-dom next vue express lodash axios moment dayjs typescript webpack vite eslint prettier jest mocha chai dotenv cors body-parser jsonwebtoken bcrypt bcryptjs mongoose sequelize prisma pg mysql2 redis ioredis socket.io uuid nanoid chalk commander yargs inquirer debug async underscore jquery bootstrap tailwindcss postcss autoprefixer sass rxjs zod joi yup ajv express-session passport helmet morgan nodemon ts-node tsx esbuild rollup babel-core @babel/core node-fetch cross-env rimraf glob minimist semver request superagent cheerio puppeteer playwright sharp multer formidable openai @anthropic-ai/sdk langchain @langchain/core ai ollama discord.js telegraf stripe aws-sdk firebase graphql apollo-server three d3 chart.js electron'.split(' '),
  PyPI: 'requests numpy pandas flask django fastapi uvicorn pydantic sqlalchemy psycopg2 pymongo redis celery boto3 botocore pyyaml jinja2 click rich typer pytest setuptools wheel pip urllib3 certifi idna charset-normalizer cryptography pyjwt bcrypt passlib httpx aiohttp beautifulsoup4 lxml scrapy selenium pillow matplotlib scipy scikit-learn tensorflow torch transformers openai anthropic langchain llama-index tiktoken huggingface-hub python-dotenv gunicorn werkzeug marshmallow paramiko colorama tqdm'.split(' '),
};

export function typosquatOf(dep) {
  const list = POPULAR[dep.ecosystem];
  if (!list) return null;
  const name = dep.name.toLowerCase();
  if (list.includes(name)) return null;
  for (const pop of list) {
    if (Math.abs(pop.length - name.length) > 2 || pop.length < 4) continue;
    const d = damerau(name, pop);
    if (d === 1 || (d === 2 && pop.length >= 8)) return pop;
    if (name.replace(/[-_.]/g, '') === pop.replace(/[-_.]/g, '') && name !== pop) return pop;
  }
  return null;
}

export function damerau(a, b) {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  }
  return d[a.length][b.length];
}

// ---------------- Licenses ----------------
const STRONG_COPYLEFT = /^(?:AGPL|SSPL|GPL|EUPL|OSL|RPL|CPAL)/i;
const WEAK_COPYLEFT = /^(?:LGPL|MPL|EPL|CDDL|CC-BY-SA)/i;
const NONCOMMERCIAL = /(?:CC-BY-NC|BUSL|Commons-Clause|Elastic-2|PolyForm)/i;

export function licenseRisk(license) {
  if (!license) return null;
  const l = String(license).replace(/[()]/g, '');
  if (/\bOR\b/i.test(l) && l.split(/\s+OR\s+/i).some((x) => !STRONG_COPYLEFT.test(x.trim()) && !NONCOMMERCIAL.test(x.trim()))) return null;
  if (NONCOMMERCIAL.test(l)) return { severity: 'high', kind: 'non-commercial or source-available' };
  if (STRONG_COPYLEFT.test(l)) return { severity: 'medium', kind: 'strong copyleft' };
  if (WEAK_COPYLEFT.test(l)) return { severity: 'low', kind: 'weak copyleft' };
  if (/UNLICENSED|SEE LICENSE IN/i.test(l)) return { severity: 'low', kind: 'proprietary or custom' };
  return null;
}
