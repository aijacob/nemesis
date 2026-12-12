// Shared visual system for the HTML report and the local console.
// No external fonts, scripts or images: both pages work offline and under a strict CSP.
export const THEME_CSS = `
:root{
  --bg:#f6f5f1;--panel:#ffffff;--ink:#16181d;--ink-2:#4a4f5c;--ink-3:#7b8090;--line:#e3e1da;--line-2:#d2cfc5;
  --accent:#b4231a;--accent-ink:#ffffff;--focus:#1f5fbf;
  --crit:#7a1fa2;--high:#c0261b;--med:#b86e00;--low:#2a62b8;--info:#5f6675;
  --ok:#1d7a46;--warn:#9a6a00;--mono:ui-monospace,"Cascadia Code","SF Mono",Menlo,Consolas,monospace;
  --sans:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  --r:6px;
}
@media (prefers-color-scheme: dark){
  :root:not([data-theme="light"]){
    --bg:#0f1013;--panel:#17191e;--ink:#eceae4;--ink-2:#b4b6bd;--ink-3:#80848f;--line:#262930;--line-2:#33363e;
    --accent:#ef5a4c;--accent-ink:#120606;--focus:#6aa2ff;
    --crit:#c58af0;--high:#ff7a6e;--med:#f0b04a;--low:#79a8ff;--info:#9aa0ad;--ok:#5ccf8c;--warn:#e7c25a;
  }
}
:root[data-theme="dark"]{
  --bg:#0f1013;--panel:#17191e;--ink:#eceae4;--ink-2:#b4b6bd;--ink-3:#80848f;--line:#262930;--line-2:#33363e;
  --accent:#ef5a4c;--accent-ink:#120606;--focus:#6aa2ff;
  --crit:#c58af0;--high:#ff7a6e;--med:#f0b04a;--low:#79a8ff;--info:#9aa0ad;--ok:#5ccf8c;--warn:#e7c25a;
}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 var(--sans);-webkit-font-smoothing:antialiased}
a{color:inherit}
code,pre,.mono{font-family:var(--mono);font-size:.86em}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.wrap{max-width:1120px;margin:0 auto;padding:28px 20px 64px}
.brand{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap}
.brand b{font-size:18px;letter-spacing:.14em}
.brand span{color:var(--ink-3);font-size:13px}
.nm-logo{display:block;height:28px;width:auto;max-width:100%;align-self:flex-start;color:var(--ink)}
.nm-logo .r{fill:var(--accent)}
.logo-block{display:flex;flex-direction:column;gap:8px}
.logo-block span{color:var(--ink-3);font-size:12px;line-height:1.35}
h1{font-size:28px;line-height:1.2;margin:22px 0 4px;font-weight:650;letter-spacing:-.01em}
h2{font-size:15px;margin:36px 0 12px;font-weight:650}
.sub{color:var(--ink-2);margin:0}
.meta{color:var(--ink-3);font-size:13px;margin-top:6px}
.tally{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));border:1px solid var(--line);border-radius:var(--r);background:var(--panel);margin-top:22px;overflow:hidden}
.tally>div{padding:14px 16px;border-left:1px solid var(--line)}
.tally>div:first-child{border-left:0}
.tally .n{font-size:26px;font-weight:650;line-height:1;font-variant-numeric:tabular-nums}
.tally .n.sev{display:block;font-size:26px;text-transform:none}
.tally .n.sev::before{display:none}
.tally .l{font-size:12px;color:var(--ink-3);margin-top:6px}
.sev{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:600;text-transform:capitalize;white-space:nowrap}
.sev::before{content:"";width:8px;height:8px;border-radius:2px;background:currentColor}
.sev.critical{color:var(--crit)}.sev.high{color:var(--high)}.sev.medium{color:var(--med)}.sev.low{color:var(--low)}.sev.info{color:var(--info)}
.st{font-size:12px;color:var(--ink-3);white-space:nowrap}
.st.confirmed{color:var(--high)}.st.false_positive{color:var(--ink-3);text-decoration:line-through}.st.disputed{color:var(--warn)}
.list{border:1px solid var(--line);border-radius:var(--r);background:var(--panel);overflow:hidden}
.row{display:grid;grid-template-columns:96px 1fr auto;gap:14px;padding:14px 16px;border-top:1px solid var(--line);align-items:start}
.row:first-child{border-top:0}
.row h3{margin:0;font-size:15px;font-weight:600}
.loc{color:var(--ink-3);font-size:13px;font-family:var(--mono);word-break:break-all}
details>summary{cursor:pointer;list-style:none}
details>summary::-webkit-details-marker{display:none}
.body{margin-top:10px;color:var(--ink-2);font-size:14px}
.body p{margin:6px 0}
.body .k{color:var(--ink-3);font-size:12px;display:block;margin-top:10px}
pre.snip{background:var(--bg);border:1px solid var(--line);border-radius:4px;padding:10px 12px;overflow:auto;margin:8px 0 0;white-space:pre-wrap;word-break:break-word}
.empty{padding:28px 16px;color:var(--ink-3);text-align:center}
.foot{margin-top:40px;color:var(--ink-3);font-size:12px;border-top:1px solid var(--line);padding-top:14px}
@media (max-width:640px){
  .tally{grid-template-columns:repeat(3,minmax(0,1fr))}
  .tally>div:nth-child(4){border-left:0}
  .tally>div:nth-child(n+4){border-top:1px solid var(--line)}
  .row{grid-template-columns:1fr}
  h1{font-size:22px}
}
`;

export function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
