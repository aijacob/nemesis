// Places where a system trusts something it has not checked: where a saved secret is sent, who reaches a new server
// first, who wrote an email, which hop passed on an address. Learned from an outside audit of a production support desk.
// Every check reads one file as text. Two of them need the whole project: another file may check senders, and a later
// migration may add the end date. scanRepo settles those with CHECKS_SENDER and KEY_ENDS_LATER.
import { SUPPORT_ENDS } from './support-ends.js';

export const BOUNDARY_CHECKS = {
  'secret-follows-address': { severity: 'medium', confidence: 0.6, cwe: 'CWE-522', owasp: 'A04', title: 'Saved secret kept when the address it is sent to changes', why: 'The settings form shows a mask instead of the secret, and saving the mask keeps the stored value. The server address in the same form can change at the same time, so anyone who can edit the settings points it at their own server and receives the API key, mail password or client secret they were never shown.', fix: 'When the host, URL or issuer differs from the saved one, ask for the secret again and refuse the mask. Compare scheme, host and port before restoring the stored value, in test-connection endpoints too.' },
  'open-first-setup': { severity: 'high', confidence: 0.6, cwe: 'CWE-306', owasp: 'A07', title: 'First visitor to a new server becomes the administrator', why: 'While there are no users, the setup or sign-up handler creates an administrator for whoever asks. A new server on a public address is found by scanners within minutes, so a stranger can claim it before its owner does. The same happens again if the users table is ever empty.', fix: 'Require a one-time setup code that only the person at the server can read: print it in the server log or take it from an environment variable, compare it in constant time and throw it away after use. Creating the first administrator from the command line works too.' },
  'two-factor-replaced-early': { severity: 'medium', confidence: 0.6, cwe: 'CWE-308', owasp: 'A07', title: 'Starting two-step setup switches the current one off', why: 'The handler that begins setup stores a new secret over the one in use and marks two-step verification as off. Someone with a stolen session only has to open the setup page to remove the second step, and a person who stops halfway loses their protection without noticing.', fix: 'Keep the new secret apart (`totp_pending_secret`) and swap it in only after a code made with it is accepted. Ask for the password, and a current code when two-step verification is on, before setup, disabling or new recovery codes.' },
  'private-peer-is-proxy': { severity: 'medium', confidence: 0.6, cwe: 'CWE-348', owasp: 'A05', title: 'Every private address is trusted as the proxy', why: 'X-Forwarded-For is believed whenever the connection comes from a private or loopback address. Another container, a colleague on the same network or a published Docker port (where every visitor seems to come from the bridge address) can then write any client IP, which defeats rate limits, lockouts, IP blocks and audit logs.', fix: 'Trust the header only from proxies named in a setting (`TRUSTED_PROXIES`, as addresses or ranges), use the connection address when the setting is empty, and walk the header from the right.' },
  'inbound-email-unverified': { severity: 'medium', confidence: 0.45, cwe: 'CWE-290', owasp: 'A07', title: 'Incoming email matched to a person by its From address alone', why: 'Anyone can write any From address. The mail is matched to a customer or user without reading whether SPF, DKIM or DMARC passed, so a forged message lands in that person\'s history and can join their conversation, get replies with their details or trigger actions in their name.', fix: 'Read the Authentication-Results header your own mail server added (the topmost one with its name) or check DKIM yourself. Treat a message without a pass for the From domain as unverified: label it, give it its own record and keep it out of existing threads.' },
  'api-key-never-ends': { severity: 'low', confidence: 0.6, cwe: 'CWE-613', owasp: 'A07', title: 'API keys have no end date', why: 'The table that stores the keys this app hands out has no expiry column. A key that leaks in a log, an old laptop or a former supplier\'s system works for ever, and nobody is prompted to replace it.', fix: 'Add `expires_at`, check it on every request, offer a default such as 90 days when a key is made, and show when each key was last used. Limit what each key may do as well.' },
  'webhook-answered-first': { severity: 'medium', confidence: 0.6, cwe: 'CWE-754', owasp: 'A04', title: 'Webhook answered before the event is saved', why: 'The handler says 200 and only then stores the event. If the process restarts or the database refuses the write in between, the sender believes it was delivered and never sends it again: a lost payment, message or cancellation that leaves no trace.', fix: 'Check the signature, write the raw event to a table or durable queue, then answer 200, and work on it from there. Answer with an error when the write fails so the sender tries again, and skip event ids you already have.' },
  'base-image-ended': { severity: 'medium', confidence: 0.85, cwe: 'CWE-1104', owasp: 'A06', title: 'Container built on a version that no longer gets security fixes', why: 'The base image, or the system inside it, is past its end-of-life date. New holes in its packages stay open however often you rebuild, and package scanners may say nothing because no fix exists.', fix: 'Move to a supported version, rebuild, and let Dependabot or Renovate watch the Dockerfile. Dates are on https://endoflife.date.' },
};

const near = (code, i, re, before, after) => re.test(code.slice(Math.max(0, i - before), i + after));

// Every match that is not on a comment line.
function* all(code, re) {
  re.lastIndex = 0;
  let m;
  while ((m = re.exec(code))) {
    const start = code.lastIndexOf('\n', m.index) + 1;
    if (!/^\s*(?:\/\/|\/?\*|#|--)/.test(code.slice(start, Math.min(start + 80, m.index + 2)))) yield m;
    if (!m[0]) re.lastIndex++;
  }
}

// The rest of the block that index i is in, without what follows its closing brace.
function restOfBlock(code, i, max = 6000) {
  let depth = 0;
  const end = Math.min(code.length, i + max);
  for (let j = i; j < end; j++) {
    if (code[j] === '{') depth++;
    else if (code[j] === '}' && --depth < 0) return code.slice(i, j);
  }
  return code.slice(i, end);
}

// ---- a masked secret that follows a changed address ----
const MASK_TEST = /[!=]==?\s*(?:["'`][*•●]{3,40}["'`]|(?:\w{1,40}\.){0,3}(?:MASK(?:ED)?\w{0,20}|[mM]asked\w{0,20}|REDACTED|[rR]edacted|\w{0,20}PLACEHOLDER|[sS]ecretPlaceholder|secret_placeholder)\b)|(?:startsWith|startswith|HasPrefix|includes|Contains|start_with\?)\s*\(\s*(?:\w{1,40}\s*,\s*)?["'`][*•●]{2,40}["'`]\s*\)/g;
const ADDRESS = /(?:base|server|api|smtp|imap|webhook|callback|token|auth|service|ldap|proxy)_?-?(?:url|uri|host|endpoint|address)\b|\bendpoint\b|\bhost(?:name)?\b|\bissuer\b|\burl\b/i;
const ADDRESS_CHECKED = /\bsame\w{0,20}\s*\(|[mM]oved\b|(?:url|uri|host|endpoint|issuer|address)\b[\])'"\s]{0,6}[!=]==?\s*(?:[\w$]{1,40}[.[?'"\]]{1,3}){1,4}|(?:url|uri|host|endpoint|issuer|address)\w{0,10}[cC]hanged/i;
const RESTORED = /\b(\w{2,40})["'\]]{0,2}\s*=\s*[^=\n;]{0,80}?[.[]["']?\1\b|\?\s*(?:\w{1,40}\.)?(?:old|existing|current(?!Target)|stored|saved|prev\w{0,6})\w{0,20}(?:\.|\[|\?\.)|=\s*(?:\w{1,40}\.)?(?:old|existing|current(?!Target)|cur(?!rent)|stored|saved|prev\w{0,6})\w{0,20}(?:\.|\[|->|\?\.)/;

// ---- first-run setup that anyone can take ----
const USERS_COUNTED = /COUNT\s*\(\s*(?:\*|1|id)\s*\)\s+(?:AS\s+\w{1,30}\s+)?FROM\s+["`]?(?:\w{1,30}_)?(?:users?|accounts?|admins?)\b|\b(?:users?|User|admins?|Admin)(?:Model|Repo|Repository|s)?\.(?:count|countDocuments|estimatedDocumentCount|exists|none\?|any\?)\b|User\.objects\.(?:count|exists)\(|User::count\(|select\(\s*(?:func\.)?count\([^)\n]{0,60}[uU]ser/g;
const IS_ZERO = /(?:[=!]==?|>|===)\s*0\b|<\s*1\b|\bnot\s+\w{0,30}(?:user|admin|exist)|!\s*(?:await\s+)?\w{0,30}(?:[uU]ser|[aA]dmin|[eE]xist)|none\?|\bexists\(\)\)?\s*[:{]?\s*(?:raise|return|abort|throw)\b/;
const MAKES_ADMIN = /\b[rR]ole\w{0,6}["']?\s*(?:[:=]|=>)\s*["'](?:admin|owner|super_?admin|administrator|root)["']|\bis_?(?:admin|superuser|owner|staff)["']?\s*(?:[:=]|=>)\s*(?:true\b|1\b)|\?\s*["'](?:admin|owner|ADMIN|OWNER)["']\s*:/i;
const CREATES = /\b(?:create|insert|register|sign_?up|new)\w{0,20}(?:User|Admin|Account|\()|INSERT\s+INTO/i;
const SETUP_PLACE = /set_?-?up|install|first_?-?run|bootstrap|onboard|initiali[sz]e|register|sign_?-?up/i;
const SETUP_SECRET = /(?:set_?-?up|install(?:ation)?|bootstrap|init(?:ial)?|invit(?:e|ation)|registration|claim|admin|activation)_?-?(?:token|code|secret|key|pin)\b/i;
const OFFLINE = /(?:^|\/)(?:seeds?|seeders?|cli|cmd|scripts?|migrations?|fixtures?|management|commands)(?:\/|\.)|seed/i;

// ---- a sender nobody vouched for ----
const READS_MAIL = /go-message|go-imap|imapflow|node-imap|imap-simple|mailparser|simpleParser|postal-mime|PostalMime|imaplib|message_from_(?:bytes|string|binary_file)|BytesParser|ImapClient|php-imap|Webklex|Net::IMAP|ActionMailbox|inbound[-_ ]?(?:email|mail|parse)/i;
const FROM_READ = /AddressList\(\s*"From"\s*\)|(?<!['"])\b(?:parsed|mail|email|msg|message|envelope)\w{0,12}\.from\b(?!\s*=[^=])|\[\s*["'][Ff]rom["']\s*\](?!\s*=[^=])|\.get\(\s*["'][Ff]rom["']\s*\)|Envelope\.From|getFrom\(\)/;
const FINDS_PERSON = /(?:[fF]ind|[gG]et|[lL]ookup|[rR]esolve|[uU]psert|[mM]atch|firstOrCreate|getOrCreate|get_or_create|update_or_create)_?\w{0,12}_?(?:Contact|Customer|User|Ticket|Conversation|Lead|Member|Thread|contact|customer|user|ticket|conversation|thread)\w{0,20}\s*\(|(?:user|contact|customer|ticket|lead)s?\.(?:find\w{0,20}|upsert|findOne|objects|where)\b|(?:User|Contact|Customer|Ticket|Lead)\.(?:objects|find\w{0,20}|where|query)\b|FROM\s+(?:users|contacts|customers|tickets)\b/;
export const CHECKS_SENDER = /Authentication-Results|\bauthres\b|\bdmarc\b|\bdkim\b|spf_?-?(?:pass|result|verdict|check)/i;

// ---- two-step verification replaced before it is confirmed ----
const TWO = '(?:totp|mfa|otp|2fa|two_?factor|twofa)';
const SECRET_AND_OFF = [
  new RegExp(`\\bSET\\b[^;\`\\n]{0,200}?\\b\\w{0,20}${TWO}\\w{0,10}(?:secret|key)\\s*=\\s*(?:\\?|\\$\\d|:\\w{1,30}|%s)[^;\`\\n]{0,160}?${TWO}\\w{0,10}enabled\\s*=\\s*(?:0|false)\\b`, 'gi'),
  new RegExp(`\\bSET\\b[^;\`\\n]{0,200}?${TWO}\\w{0,10}enabled\\s*=\\s*(?:0|false)\\b[^;\`\\n]{0,160}?${TWO}\\w{0,10}(?:secret|key)\\s*=\\s*(?:\\?|\\$\\d|:\\w{1,30}|%s)`, 'gi'),
  new RegExp(`${TWO}_?(?:secret|key)\\s*:\\s*(?!null|undefined|''|""|nil|None)[\\w$][^,{}\\n]{0,80},\\s*${TWO}_?enabled\\s*:\\s*false\\b`, 'gi'),
];
const ALREADY_ON = new RegExp(`\\bif\\b[^\\n{]{0,80}${TWO}\\w{0,6}_?enabled`, 'i');

// ---- any private neighbour counts as the proxy ----
const FORWARDED = /X-Forwarded-For/gi;
const PRIVATE_PEER = /\.IsPrivate\(\)|\bis_private\b|\bisPrivate\w{0,12}\(|\binternalIP\(|\bisInternal\w{0,12}\(|\bprivate_?(?:ip|range|network)s?\b/i;
const PEER = /RemoteAddr|remoteAddress|remote_addr|REMOTE_ADDR|client\.host|getRemoteAddr/;
const NAMED_PROXIES = /trusted_?-?prox|TRUSTED_?PROX|proxy_?allow_?list|known_?prox/i;

// ---- API keys that live forever ----
const KEY_NAMES = '(?:api_?keys?|personal_?access_?tokens?|api_?tokens?|access_?keys?)';
const KEY_TABLES = [
  new RegExp(`CREATE\\s+TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?["\`\\w.]{0,60}?${KEY_NAMES}["\`]?\\s*\\(([^;]{0,2500})`, 'gi'),
  /\bmodel\s+(?:ApiKey|ApiToken|PersonalAccessToken|AccessKey)s?\s*\{([^}]{0,2500})\}/g,
  new RegExp(`Table\\(\\s*["']${KEY_NAMES}["']\\s*,\\s*\\{([^;]{0,2000})`, 'gi'),
];
const IS_OURS = /hash|prefix|last_?used|digest/i; // a key this app hands out, not one it keeps for another service
const ENDS = /expir|valid_?(?:until|to)\b|not_?after|\bttl\b/i;
export const KEY_ENDS_LATER = new RegExp(`ALTER\\s+TABLE\\s+(?:IF\\s+EXISTS\\s+)?["\`\\w.]{0,60}?${KEY_NAMES}\\b[^;]{0,300}?expir`, 'i');

// ---- answered first, stored later ----
const ACK = /(?<!return\s)\bres(?:ponse)?\.(?:sendStatus\(\s*20[0-4]\s*\)|status\(\s*20[0-4]\s*\)\s*\.\s*(?:send|json|end)\([^\n;]{0,120}?\)|(?:send|json|end)\(\s*(?:\{[^{}\n]{0,80}\}|["'`][^"'`\n]{0,30}["'`])\s*\))|\bw\.WriteHeader\(\s*(?:http\.StatusOK|200)\s*\)/g;
const KEEPS = /\b(?:enqueue\w{0,10}|publish|upsert|insert\w{0,10}|queue\.add|queue\.send\w{0,12}|sendMessage|Enqueue\w{0,10}|Insert\w{0,10}|Publish)\s*\(|\.(?:save|create|Save|Create|Exec\w{0,8})\s*\(|INSERT\s+INTO/;
const WORKS = /\bawait\s+(?!res\b)|\bgo\s+func\b|\.(?:create|insert\w{0,6}|update\w{0,6}|save|upsert|Exec\w{0,8}|Create\w{0,12}|Save\w{0,12}|Insert\w{0,12}|Receive\w{0,12}|Store\w{0,12}|Mark\w{0,12})\s*\(/;

const CODE = new Set(['js', 'ts', 'py', 'php', 'go', 'rb', 'java', 'kotlin', 'cs']);

function boundaryChecks(code, path, lang) {
  const out = [];
  const add = (check, index, detail) => out.push({ check, index, detail });
  if (CODE.has(lang)) {
    for (const m of all(code, MASK_TEST)) {
      const after = code.slice(m.index, m.index + 260);
      if (!RESTORED.test(after) || !near(code, m.index, ADDRESS, 2500, 2500)) continue;
      if (near(code, m.index, ADDRESS_CHECKED, 700, 500)) continue;
      add('secret-follows-address', m.index, 'The form sends back the mask, and the saved secret is put in its place.');
    }
    if (!OFFLINE.test(path) && SETUP_PLACE.test(`${path}\n${code}`) && !SETUP_SECRET.test(code)) {
      for (const m of all(code, USERS_COUNTED)) {
        if (!near(code, m.index, IS_ZERO, 60, 500)) continue;
        const area = code.slice(Math.max(0, m.index - 1500), m.index + 2000);
        const admin = MAKES_ADMIN.exec(area);
        if (!admin || !CREATES.test(area) || /where\b[^\n]{0,60}$/i.test(area.slice(0, admin.index))) continue;
        add('open-first-setup', m.index, 'While there are no users, this creates an administrator for whoever asks.');
        break;
      }
    }
    if (READS_MAIL.test(code) && !CHECKS_SENDER.test(code)) {
      const m = FROM_READ.exec(code);
      if (m && FINDS_PERSON.test(code)) add('inbound-email-unverified', m.index, 'The sender is matched to a person, and nothing here or nearby reads an SPF, DKIM or DMARC result.');
    }
    for (const re of SECRET_AND_OFF) {
      for (const m of all(code, re)) {
        if (near(code, m.index, /\bcreate\w{0,12}\(|INSERT\s+INTO/, 250, 0) || near(code, m.index, ALREADY_ON, 1200, 0)) continue;
        add('two-factor-replaced-early', m.index, 'One write stores the new secret and switches two-step verification off.');
      }
    }
    if (!NAMED_PROXIES.test(code)) {
      for (const m of all(code, FORWARDED)) {
        const area = code.slice(Math.max(0, m.index - 1200), m.index + 1200);
        if (!PRIVATE_PEER.test(area) || !PEER.test(area)) continue;
        add('private-peer-is-proxy', m.index, 'The header is believed as soon as the connection comes from a private address.');
        break;
      }
    }
    if (/webhook/i.test(path) || /webhook/i.test(code)) {
      for (const m of all(code, ACK)) {
        const before = code.slice(Math.max(0, m.index - 1800), m.index);
        if (!/webhook/i.test(path) && !/webhook|signature/i.test(before.replace(/^\s*(?:\/\/|#).*$/gm, ''))) continue;
        const rest = restOfBlock(code, m.index + m[0].length);
        if (/^\s*;?\s*(?:return|break|continue)\b/.test(rest) || KEEPS.test(before) || !WORKS.test(rest)) continue;
        add('webhook-answered-first', m.index, 'The sender is told all is well before anything is stored.');
      }
    }
  }
  if ((CODE.has(lang) || lang === 'sql' || /\.prisma$/.test(path)) && !KEY_ENDS_LATER.test(code)) {
    for (const re of KEY_TABLES) {
      for (const m of all(code, re)) {
        if (IS_OURS.test(m[1]) && !ENDS.test(m[1])) add('api-key-never-ends', m.index, 'The table has no column for an end date.');
      }
    }
  }
  return out;
}

// ---- images that no longer get security fixes ----
const IMAGE = /^[ \t]*(?:FROM[ \t]+(?:--\S+[ \t]+)*|(?:-[ \t]+)?image:[ \t]*["']?)((?:[\w.-]+(?::\d+)?\/)*)([a-z]+):([\w.-]+)/gim;

// The products in a tag such as node:18-alpine3.19: what the image is, and the system it stands on.
function productsIn(name, tag) {
  const found = [];
  const add = (product, version) => {
    const lines = SUPPORT_ENDS[product];
    if (!lines || !version) return;
    const cycle = [version, version.split('.').slice(0, 2).join('.'), version.split('.')[0]].find((v) => lines[v]);
    if (cycle) found.push({ product, cycle, ends: lines[cycle] });
  };
  add(name, (/^v?(\d+(?:\.\d+){0,2})/.exec(tag) || /^([a-z]+)(?:-\d+|-slim)?$/.exec(tag) || [])[1]);
  add('alpine', (/alpine(\d+\.\d+)/.exec(tag) || [])[1]);
  for (const word of tag.split(/[-.]/).slice(1)) if (/^[a-z]{5,}$/.test(word) && word !== 'alpine') { add('debian', word); add('ubuntu', word); }
  return found;
}

export function endedImages(code, today = new Date().toISOString().slice(0, 10)) {
  const out = [];
  let lastFrom = 0;
  for (const m of all(code, /^[ \t]*FROM[ \t]/gim)) lastFrom = m.index;
  for (const m of all(code, IMAGE)) {
    if (m[1] && !/^(?:docker\.io\/)?(?:library\/)?$/.test(m[1])) continue;
    const ended = productsIn(m[2], m[3]).filter((p) => p.ends < today).sort((a, b) => a.ends.localeCompare(b.ends))[0];
    if (!ended) continue;
    const last = m.index >= lastFrom; // earlier stages only build
    out.push({ check: 'base-image-ended', index: m.index + m[0].search(/\S/), last, detail: `${ended.product} ${ended.cycle} got its last security fixes on ${ended.ends}.` });
  }
  return out;
}

const isCompose = (path) => /(^|\/)(?:docker-)?compose[^/]*\.ya?ml$/i.test(path);

export function auditBoundary(path, lang, text) {
  const code = text.split(/\r?\n/).map((l) => (l.length > 4000 ? '' : l)).join('\n'); // minified or generated lines
  const found = lang === 'docker' || isCompose(path) ? endedImages(code) : boundaryChecks(code, path, lang);
  const ends = [];
  for (let i = code.indexOf('\n'); i >= 0; i = code.indexOf('\n', i + 1)) ends.push(i);
  const lineOf = (index) => {
    let lo = 0;
    for (let hi = ends.length; lo < hi; ) {
      const mid = (lo + hi) >> 1;
      if (ends[mid] < index) lo = mid + 1;
      else hi = mid;
    }
    return lo + 1;
  };
  return found.map((r) => ({
    check: r.check,
    line: lineOf(r.index),
    severity: r.last === false ? 'low' : BOUNDARY_CHECKS[r.check].severity, // an earlier build stage does not ship
    detail: r.detail,
  }));
}
