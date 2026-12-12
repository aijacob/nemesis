// Every outbound request goes through here. Hosts must be on the allowlist,
// cross-host redirects are refused, responses are size-capped and timed out.
// There is no telemetry and no other network path in nemesis.

const allow = new Set(['api.osv.dev', 'registry.npmjs.org', 'pypi.org', 'api.github.com']);
let offline = false;
const MAX_BYTES = 8 * 1024 * 1024;

export function allowHost(urlOrHost) {
  if (!urlOrHost) return;
  try {
    const host = urlOrHost.includes('://') ? new URL(urlOrHost).hostname : urlOrHost;
    allow.add(host.toLowerCase());
  } catch {
    /* ignore malformed */
  }
}

export function setOffline(v) {
  offline = !!v;
}

export function isOffline() {
  return offline;
}

export function allowedHosts() {
  return [...allow].sort();
}

export class EgressError extends Error {}

export async function request(url, { method = 'GET', headers = {}, body, timeoutMs = 60000, maxBytes = MAX_BYTES, json = true } = {}) {
  if (offline) throw new EgressError(`offline mode: refused ${method} ${safeUrl(url)}`);
  let current = new URL(url);
  for (let hop = 0; hop < 5; hop++) {
    const host = current.hostname.toLowerCase();
    if (!allow.has(host)) {
      throw new EgressError(`egress refused: ${host} is not on the allowlist (allowed: ${allowedHosts().join(', ')})`);
    }
    if (current.protocol !== 'https:' && !isLoopback(host)) {
      throw new EgressError(`egress refused: ${current.protocol} to ${host} (https only, except loopback)`);
    }
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), timeoutMs);
    let res;
    try {
      res = await fetch(current, {
        method,
        headers: { 'user-agent': 'nemesis-security', ...headers },
        body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
        redirect: 'manual',
        signal: ctrl.signal,
      });
    } catch (e) {
      clearTimeout(t);
      if (e.name === 'AbortError') throw new Error(`request timed out after ${timeoutMs} ms: ${safeUrl(current)}`);
      throw e;
    }
    if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
      clearTimeout(t);
      const next = new URL(res.headers.get('location'), current);
      if (next.hostname.toLowerCase() !== host) {
        throw new EgressError(`egress refused: redirect from ${host} to ${next.hostname}`);
      }
      current = next;
      continue;
    }
    const text = await readCapped(res, maxBytes).finally(() => clearTimeout(t));
    let data = text;
    if (json) {
      try {
        data = text ? JSON.parse(text) : null;
      } catch {
        data = text;
      }
    }
    return { status: res.status, ok: res.ok, headers: res.headers, data };
  }
  throw new Error('too many redirects');
}

async function readCapped(res, maxBytes) {
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      reader.cancel().catch(() => {});
      throw new Error(`response larger than ${maxBytes} bytes`);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks.map((u) => Buffer.from(u))).toString('utf8');
}

export function isLoopback(host) {
  return host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
}

function safeUrl(u) {
  try {
    const x = new URL(u);
    return `${x.protocol}//${x.host}${x.pathname}`;
  } catch {
    return '[url]';
  }
}
