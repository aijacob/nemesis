import { THEME_CSS } from '../report/theme.js';
import { LOGO_SVG, FAVICON_DATA_URI } from '../report/brand.js';

// The console page. All data is inserted with textContent / DOM APIs, never innerHTML,
// so finding text (which comes from scanned repositories) cannot inject markup.
export function consolePage(nonce) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NEMESIS Console</title>
<link rel="icon" href="${FAVICON_DATA_URI}">
<style nonce="${nonce}">${THEME_CSS}
body{min-height:100vh}
.app{display:grid;grid-template-columns:280px 1fr;min-height:100vh}
aside{border-right:1px solid var(--line);background:var(--panel);padding:20px 0;display:flex;flex-direction:column;gap:6px}
aside .logo-block{padding:2px 18px 16px;border-bottom:1px solid var(--line)}
aside .nm-logo{height:30px}
aside .logo-block span{font-size:11px}
.actions{display:flex;flex-direction:column;gap:6px;padding:14px 18px;border-bottom:1px solid var(--line)}
button{font:inherit;font-size:13px;border:1px solid var(--line-2);background:var(--panel);color:var(--ink);border-radius:var(--r);padding:7px 11px;cursor:pointer;text-align:left}
button:hover{border-color:var(--ink-3)}
button.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-ink);font-weight:600}
button:disabled{opacity:.55;cursor:default}
.runs{overflow:auto;flex:1;padding:6px 8px}
.run{display:block;width:100%;border:0;border-radius:4px;padding:9px 10px;margin:1px 0;background:none}
.run:hover{background:var(--bg)}
.run.on{background:var(--bg);box-shadow:inset 3px 0 0 var(--accent)}
.run b{display:block;font-size:13px;font-weight:600;text-transform:capitalize}
.run small{color:var(--ink-3);font-size:12px}
.run .dots{display:flex;gap:8px;margin-top:3px;font-size:12px;font-variant-numeric:tabular-nums}
main{min-width:0}
.bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:22px}
.bar input,.bar select{font:inherit;font-size:13px;border:1px solid var(--line-2);background:var(--panel);color:var(--ink);border-radius:var(--r);padding:7px 10px}
.bar input{flex:1;min-width:180px}
.chip{font-size:12px;color:var(--ink-3)}
.chip.pad{padding:8px 10px}
.status-line{font-size:13px;color:var(--ink-2);padding:10px 18px;border-top:1px solid var(--line)}
.btns{display:flex;gap:8px;margin-top:12px;flex-wrap:wrap}
.btns button{font-size:12px;padding:5px 9px}
.exports{display:flex;gap:6px;flex-wrap:wrap}
.exports a{font-size:12px;color:var(--ink-2);text-decoration:none;border:1px solid var(--line);border-radius:4px;padding:3px 8px}
.exports a:hover{border-color:var(--ink-3)}
.toggle{margin-left:auto}
@media (max-width:820px){.app{grid-template-columns:1fr}aside{border-right:0;border-bottom:1px solid var(--line)}.runs{max-height:220px}}
</style></head><body>
<div class="app">
<aside>
  <div class="logo-block">${LOGO_SVG}<span>Neural Evaluation, Monitoring &amp; Exploitation Security Intelligence System</span></div>
  <div class="actions">
    <button class="primary" id="b-scan">Scan and verify</button>
    <button id="b-deep">Deep scan (model reads risky files)</button>
    <button id="b-deps">Audit dependencies</button>
    <button id="b-mcp">Audit MCP setup</button>
  </div>
  <div class="runs" id="runs" aria-label="Saved runs"></div>
  <div class="status-line" id="status">Loading…</div>
</aside>
<main class="wrap" id="main"><p class="sub">Loading…</p></main>
</div>
<script nonce="${nonce}">
(() => {
  const $ = (s) => document.querySelector(s);
  const h = (tag, attrs = {}, ...kids) => {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'class') el.className = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else if (v !== false && v != null) el.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    return el;
  };
  const api = async (p, opts = {}) => {
    const r = await fetch(p, { ...opts, headers: { 'content-type': 'application/json', 'x-nemesis': '1', ...(opts.headers || {}) } });
    if (!r.ok) throw new Error(await r.text());
    return r.json();
  };
  const SEV = ['critical', 'high', 'medium', 'low', 'info'];
  const KIND = { scan: 'Code scan', deps: 'Dependencies', redteam: 'Red team', mcp: 'MCP audit' };
  let current = null, meta = {}, filter = { q: '', sev: '', status: 'open' };

  try { const t = localStorage.getItem('nemesis-theme'); if (t) document.documentElement.dataset.theme = t; } catch {}

  async function loadRuns(selectId) {
    const runs = await api('/api/runs');
    const box = $('#runs'); box.replaceChildren();
    if (!runs.length) box.append(h('p', { class: 'chip pad' }, 'No runs yet. Start a scan.'));
    for (const r of runs) {
      const s = r.summary || {};
      box.append(h('button', { class: 'run' + (current && current.id === r.id ? ' on' : ''), onclick: () => open(r.id) },
        h('b', {}, KIND[r.kind] || r.kind),
        h('small', {}, new Date(r.startedAt).toLocaleString()),
        h('div', { class: 'dots' }, SEV.slice(0, 4).map((k) => h('span', { class: 'sev ' + k }, s[k] || 0)))));
    }
    if (selectId) open(selectId); else if (!current && runs[0]) open(runs[0].id); else if (!runs.length) empty();
  }

  function empty() {
    $('#main').replaceChildren(h('h1', {}, 'No results yet'), h('p', { class: 'sub' }, 'Run a scan from the left. Findings are verified by your connected model; nothing is sent anywhere else.'));
  }

  async function open(id) {
    current = await api('/api/runs/' + encodeURIComponent(id));
    document.querySelectorAll('.run').forEach((b) => b.classList.remove('on'));
    draw();
    loadRunsQuiet();
  }
  async function loadRunsQuiet() {
    const runs = await api('/api/runs');
    const btns = document.querySelectorAll('.run');
    runs.forEach((r, i) => btns[i] && btns[i].classList.toggle('on', current && r.id === current.id));
  }

  function visible() {
    return (current.findings || []).filter((f) => {
      if (filter.status === 'open' && (f.status === 'false_positive')) return false;
      if (filter.status && filter.status !== 'open' && f.status !== filter.status) return false;
      if (filter.sev && f.severity !== filter.sev) return false;
      if (filter.q) { const q = filter.q.toLowerCase(); return [f.title, f.file, f.ruleId, f.id, f.cwe].join(' ').toLowerCase().includes(q); }
      return true;
    });
  }

  function draw() {
    const r = current, s = r.summary || {};
    const list = visible();
    const main = $('#main');
    const exp = h('div', { class: 'exports' }, ['html', 'sarif', 'markdown', 'csv', 'junit', 'json'].map((f) => h('a', { href: '/api/runs/' + encodeURIComponent(r.id) + '/export/' + f }, f.toUpperCase())));
    main.replaceChildren(
      h('div', { class: 'brand' }, h('span', {}, KIND[r.kind] || r.kind), h('span', {}, '·'), h('span', {}, new Date(r.startedAt).toLocaleString()),
        h('button', { class: 'toggle', onclick: toggleTheme, 'aria-label': 'Toggle theme' }, 'Theme')),
      h('h1', {}, s.total ? (s.total + ' finding' + (s.total === 1 ? '' : 's')) : 'No findings'),
      h('p', { class: 'meta' }, [r.target, r.model || 'pattern scanner only', r.stats && r.stats.files ? r.stats.files + ' files' : null, r.kind === 'scan' && s.confirmed !== undefined ? (s.confirmed || 0) + ' confirmed · ' + (s.false_positive || 0) + ' false positives removed' : null].filter(Boolean).join(' · ')),
      h('div', { class: 'tally' }, SEV.map((k) => h('div', {}, h('div', { class: 'n sev ' + k }, s[k] || 0), h('div', { class: 'l' }, k[0].toUpperCase() + k.slice(1))))),
      h('div', { class: 'bar' },
        h('input', { type: 'search', placeholder: 'Filter by title, file, rule, CWE', value: filter.q, oninput: (e) => { filter.q = e.target.value; drawList(); }, 'aria-label': 'Filter findings' }),
        sel('sev', [['', 'All severities'], ...SEV.map((k) => [k, k])]),
        sel('status', [['open', 'Open'], ['', 'All'], ['confirmed', 'Confirmed'], ['disputed', 'Disputed'], ['uncertain', 'Uncertain'], ['unverified', 'Unverified'], ['false_positive', 'False positive']]),
        exp),
      h('h2', {}, 'Findings'),
      h('div', { class: 'list', id: 'list' }),
      (r.notes || []).length ? h('p', { class: 'foot' }, r.notes.join(' ')) : null);
    drawList();
  }

  function sel(key, opts) {
    return h('select', { 'aria-label': key, onchange: (e) => { filter[key] = e.target.value; drawList(); } }, opts.map(([v, l]) => h('option', { value: v, selected: filter[key] === v }, l)));
  }

  function drawList() {
    const box = $('#list'); if (!box) return;
    const list = visible();
    box.replaceChildren();
    if (!list.length) { box.append(h('div', { class: 'empty' }, 'Nothing matches.')); return; }
    for (const f of list) {
      const v = f.verification || {};
      const body = h('div', { class: 'body' },
        v.explanation ? h('p', {}, v.explanation) : null,
        v.exploit && v.exploit.scenario ? [h('span', { class: 'k' }, 'Exploit'), h('p', {}, v.exploit.scenario)] : null,
        v.exploit && v.exploit.payload ? h('pre', { class: 'snip' }, v.exploit.payload) : null,
        v.fix ? [h('span', { class: 'k' }, 'Fix'), h('p', {}, v.fix)] : null,
        v.consensus ? [h('span', { class: 'k' }, 'Second opinion'), h('p', {}, (v.consensus.refuted ? 'Disputed: ' : 'Upheld: ') + v.consensus.reason)] : null,
        f.snippet ? [h('span', { class: 'k' }, 'Code'), h('pre', { class: 'snip' }, f.snippet)] : null,
        f.details ? [h('span', { class: 'k' }, 'Details'), h('pre', { class: 'snip' }, f.details)] : null,
        h('div', { class: 'btns' },
          current.kind === 'scan' ? h('button', { onclick: () => copy('nemesis fix ' + f.id + ' --pr') }, 'Copy fix command') : null,
          h('button', { onclick: () => copy(f.id) }, 'Copy fingerprint'),
          h('button', { onclick: () => suppress(f) }, 'Accept risk…')));
      box.append(h('div', { class: 'row' },
        h('span', { class: 'sev ' + f.severity }, f.severity),
        h('details', {}, h('summary', {}, h('h3', {}, f.title), h('div', { class: 'loc' }, f.file + (f.line ? ':' + f.line : '') + ' · ' + f.ruleId + (f.cwe ? ' · ' + f.cwe : ''))), body),
        h('span', { class: 'st ' + f.status }, f.status.replace('_', ' '))));
    }
  }

  async function copy(text) { try { await navigator.clipboard.writeText(text); status('Copied: ' + text); } catch { status(text); } }

  async function suppress(f) {
    const reason = prompt('Why is this acceptable? (saved to .nemesis/suppressions.json; commit it to share with your team)');
    if (!reason || reason.trim().length < 3) return;
    await api('/api/suppress', { method: 'POST', body: JSON.stringify({ fingerprint: f.id, reason, ruleId: f.ruleId, file: f.file }) });
    f.status = 'false_positive';
    status('Suppressed ' + f.id + '. It will be skipped in future runs.');
    drawList();
  }

  function toggleTheme() {
    const cur = document.documentElement.dataset.theme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    const next = cur === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem('nemesis-theme', next); } catch {}
  }

  function status(t) { $('#status').textContent = t; }

  async function start(kind, extra = {}) {
    const btns = document.querySelectorAll('.actions button'); btns.forEach((b) => (b.disabled = true));
    try {
      const { job } = await api('/api/run', { method: 'POST', body: JSON.stringify({ kind, ...extra }) });
      status('Running ' + kind + '…');
      for (;;) {
        await new Promise((r) => setTimeout(r, 1200));
        const j = await api('/api/jobs/' + job);
        const lastLine = (j.log || '').trim().split(/\\r|\\n/).filter(Boolean).pop() || '';
        status(lastLine || 'Running ' + kind + '…');
        if (j.state !== 'running') { status(j.state === 'done' ? 'Done.' : 'Failed: ' + lastLine); break; }
      }
      current = null; await loadRuns();
    } catch (e) { status(e.message); }
    btns.forEach((b) => (b.disabled = false));
  }

  $('#b-scan').addEventListener('click', () => start('scan'));
  $('#b-deep').addEventListener('click', () => start('scan', { deep: true }));
  $('#b-deps').addEventListener('click', () => start('deps'));
  $('#b-mcp').addEventListener('click', () => start('mcp'));

  api('/api/meta').then((m) => { meta = m; status(m.model + ' · ' + m.root); }).catch((e) => status(e.message));
  loadRuns();
})();
</script></body></html>`;
}
