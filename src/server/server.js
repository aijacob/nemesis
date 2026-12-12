import http from 'node:http';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { listRuns, loadRun, addSuppression, removeSuppression, loadSuppressions } from '../store.js';
import { render } from '../report/index.js';
import { consolePage } from './ui.js';
import { Model } from '../llm/providers.js';
import { loadConfig } from '../config.js';
import pkg from '../version.js';

const BIN = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../bin/nemesis.js');

// Local console. Defences: loopback bind only, random token exchanged for a
// SameSite=Strict HttpOnly cookie, Host-header check against DNS rebinding,
// Origin check and a custom header on every write, strict CSP with nonces.
export function startConsole({ root, port = 4777, host = '127.0.0.1' }) {
  if (!['127.0.0.1', '::1', 'localhost'].includes(host)) throw new Error('the console only binds to loopback');
  const token = crypto.randomBytes(24).toString('hex');
  const session = crypto.randomBytes(24).toString('hex');
  const jobs = new Map();
  let actualPort = port;

  const allowedHosts = () => new Set([`127.0.0.1:${actualPort}`, `localhost:${actualPort}`, `[::1]:${actualPort}`]);

  const server = http.createServer(async (req, res) => {
    try {
      if (!allowedHosts().has(String(req.headers.host || '').toLowerCase())) return send(res, 421, 'text/plain', 'bad host');
      const url = new URL(req.url, `http://${req.headers.host}`);
      const cookies = Object.fromEntries(String(req.headers.cookie || '').split(/;\s*/).filter(Boolean).map((p) => p.split('=').map(decodeURIComponent)));
      const authed = timingSafe(cookies.nemesis_session || '', session);

      if (url.pathname === '/' && url.searchParams.get('t')) {
        if (!timingSafe(url.searchParams.get('t'), token)) return send(res, 403, 'text/plain', 'bad token');
        res.writeHead(303, { location: '/', 'set-cookie': `nemesis_session=${session}; HttpOnly; SameSite=Strict; Path=/`, 'cache-control': 'no-store' });
        return res.end();
      }
      if (!authed) return send(res, 401, 'text/plain', 'Open the console with the link printed in your terminal.');

      if (req.method !== 'GET') {
        const origin = req.headers.origin;
        if (origin && !allowedHosts().has(origin.replace(/^https?:\/\//, ''))) return send(res, 403, 'text/plain', 'bad origin');
        if (req.headers['x-nemesis'] !== '1') return send(res, 403, 'text/plain', 'missing header');
      }

      if (req.method === 'GET' && url.pathname === '/') {
        const nonce = crypto.randomBytes(16).toString('base64');
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'content-security-policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'no-referrer',
          'cache-control': 'no-store',
        });
        return res.end(consolePage(nonce));
      }
      if (req.method === 'GET' && url.pathname === '/api/meta') {
        let model = 'none';
        try {
          const m = new Model(loadConfig(root, {}));
          model = m.label();
        } catch {
          /* ignore */
        }
        return json(res, { version: pkg.version, root, model });
      }
      if (req.method === 'GET' && url.pathname === '/api/runs') return json(res, listRuns(root));
      const runMatch = url.pathname.match(/^\/api\/runs\/([\w.-]+)$/);
      if (req.method === 'GET' && runMatch) {
        const run = loadRun(root, runMatch[1]);
        return run ? json(res, run) : send(res, 404, 'text/plain', 'not found');
      }
      const exportMatch = url.pathname.match(/^\/api\/runs\/([\w.-]+)\/export\/(html|sarif|markdown|csv|junit|json)$/);
      if (req.method === 'GET' && exportMatch) {
        const run = loadRun(root, exportMatch[1]);
        if (!run) return send(res, 404, 'text/plain', 'not found');
        const ext = { html: 'html', sarif: 'sarif', markdown: 'md', csv: 'csv', junit: 'xml', json: 'json' }[exportMatch[2]];
        res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-disposition': `attachment; filename="nemesis-${run.kind}.${ext}"`, 'x-content-type-options': 'nosniff' });
        return res.end(render(run, exportMatch[2]));
      }
      if (req.method === 'GET' && url.pathname === '/api/suppressions') return json(res, loadSuppressions(root));
      if (req.method === 'POST' && url.pathname === '/api/suppress') {
        const body = await readBody(req);
        addSuppression(root, { fingerprint: String(body.fingerprint), reason: String(body.reason || ''), ruleId: body.ruleId, file: body.file, by: 'console' });
        return json(res, { ok: true });
      }
      if (req.method === 'POST' && url.pathname === '/api/unsuppress') {
        const body = await readBody(req);
        return json(res, { removed: removeSuppression(root, String(body.fingerprint)) });
      }
      if (req.method === 'POST' && url.pathname === '/api/run') {
        const body = await readBody(req);
        const kind = ['scan', 'deps', 'mcp'].includes(body.kind) ? body.kind : null;
        if (!kind) return send(res, 400, 'text/plain', 'kind must be scan, deps or mcp');
        if ([...jobs.values()].some((j) => j.state === 'running')) return send(res, 409, 'text/plain', 'a run is already in progress');
        const argv = [BIN, kind, root, '--quiet', '--fail-on', 'none', '--format', 'json'];
        if (kind === 'scan' && body.verify === false) argv.push('--no-verify');
        if (kind === 'scan' && body.deep) argv.push('--deep');
        const id = crypto.randomBytes(6).toString('hex');
        const job = { id, kind, state: 'running', startedAt: Date.now(), log: '' };
        jobs.set(id, job);
        const child = spawn(process.execPath, argv, { cwd: root, windowsHide: true, env: process.env });
        child.stderr.on('data', (d) => {
          job.log = (job.log + d).slice(-4000);
        });
        child.stdout.on('data', () => {});
        child.on('close', (code) => {
          job.state = code === 0 ? 'done' : 'failed';
          job.code = code;
        });
        return json(res, { job: id });
      }
      const jobMatch = url.pathname.match(/^\/api\/jobs\/([0-9a-f]+)$/);
      if (req.method === 'GET' && jobMatch) {
        const j = jobs.get(jobMatch[1]);
        return j ? json(res, { ...j, log: j.log.replace(/\x1b\[[0-9;]*m/g, '') }) : send(res, 404, 'text/plain', 'not found');
      }
      return send(res, 404, 'text/plain', 'not found');
    } catch (e) {
      return send(res, 400, 'text/plain', e.message);
    }
  });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      actualPort = server.address().port;
      resolve({ server, port: actualPort, url: `http://127.0.0.1:${actualPort}/?t=${token}` });
    });
  });
}

function timingSafe(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function send(res, status, type, body) {
  res.writeHead(status, { 'content-type': type, 'x-content-type-options': 'nosniff', 'cache-control': 'no-store' });
  res.end(body);
}

function json(res, data) {
  send(res, 200, 'application/json; charset=utf-8', JSON.stringify(data));
}

function readBody(req, max = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (d) => {
      size += d.length;
      if (size > max) {
        reject(new Error('body too large'));
        req.destroy();
      } else chunks.push(d);
    });
    req.on('end', () => {
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {});
      } catch {
        reject(new Error('invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}
