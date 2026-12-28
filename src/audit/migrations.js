// Database migrations. A migration that works on an empty laptop database can lock a live table for minutes, fail on
// the first row that already exists, or break the old version of the app that is still serving visitors.
//
// Only the newest files of a folder count: the older ones have run. A table created in the same file is empty, so
// nothing in it can be locked or lost.

/** key -> severity, title, cwe, why it matters, how to fix it. The CLI and the docs both read this table. */
export const MIGRATION_CHECKS = {
  'migration-loses-data': { severity: 'medium', cwe: null, title: 'Migration deletes data for good', why: 'There is no undo: going back to the previous version of the code does not bring the data back.', fix: 'Take a backup first and check that it restores. For a column, ship the code that no longer uses it, wait a few days, and drop it in a later migration. Give every DELETE and UPDATE a WHERE.' },
  'migration-breaks-running-app': { severity: 'medium', cwe: null, title: 'Migration breaks the version that is still running', why: 'During a deploy the old code runs for a while against the new schema. It still asks for the old name, so visitors get errors, and going back to the old version no longer works.', fix: 'Do it in steps: add the new column or table, write to both, copy the old rows, switch the reading, and remove the old one in a later release. A view with the old name also works for tables.' },
  'migration-fails-on-existing-rows': { severity: 'medium', cwe: null, title: 'Migration fails as soon as the table has rows', why: 'A new required column without a default has no value for the rows that are already there. It passes on an empty database and stops the deploy in production.', fix: 'Add a DEFAULT, or add the column without NOT NULL, fill it, and then set NOT NULL.' },
  'migration-locks-table': { severity: 'low', cwe: 'CWE-667', title: 'Migration locks a table while it works', why: 'PostgreSQL blocks writes (or everything) on the table until the whole of it has been read or rewritten. On a big table the app stands still for minutes.', fix: 'Indexes: `CREATE INDEX CONCURRENTLY`, alone in its file. Foreign keys and checks: add them `NOT VALID`, then `VALIDATE CONSTRAINT` in the next migration. Set `lock_timeout` so a blocked migration gives up instead of blocking everyone.' },
  'migration-concurrent-in-transaction': { severity: 'medium', cwe: null, title: 'Concurrent index inside a transaction', why: 'PostgreSQL refuses `CONCURRENTLY` in a transaction, so this migration always fails.', fix: 'Take it out of BEGIN and COMMIT, and put it alone in its own file, because most tools wrap a file with several statements in one transaction.' },
};

const FOLDER = /(?:^|\/)(?:migrations?|migrate|drizzle|schema_migrations)\//i;
const DOWN = /(?:[._-]down|[._-]rollback|[._-]undo)\.sql$|(?:^|\/)(?:down|rollback|undo|seeds?)\//i;
const NEWEST = 5;
const NAME = String.raw`((?:"[^"]+"|\w+)(?:\.(?:"[^"]+"|\w+))?)`;

export const isMigration = (path) => /\.sql$/i.test(path) && FOLDER.test(path) && !DOWN.test(path) && !/(?:^|\/)(?:tests?|fixtures?|examples?)\//i.test(path);

const show = (s) => s.replace(/"/g, '').split('.').pop();
const plain = (s) => show(s).toLowerCase();
const noComments = (s) => s.replace(/--[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');
const spaces = (s) => s.replace(/[^\n]/g, ' ');

/** Comments blanked, positions kept. Quoted text and function bodies stay in one statement. */
export function sqlStatements(sql) {
  const out = [];
  let start = 0;
  let clean = '';
  let i = 0;
  const push = (end) => { const lead = clean.match(/^\s*/)[0].length; if (clean.trim()) out.push({ text: clean.slice(lead), index: start + lead }); start = end + 1; clean = ''; };
  while (i < sql.length) {
    const two = sql.slice(i, i + 2);
    let end = -1;
    if (two === '--') { end = sql.indexOf('\n', i); end = end < 0 ? sql.length : end; clean += spaces(sql.slice(i, end)); i = end; continue; }
    if (two === '/*') { end = sql.indexOf('*/', i + 2); end = end < 0 ? sql.length : end + 2; clean += spaces(sql.slice(i, end)); i = end; continue; }
    const c = sql[i];
    if (c === "'" || c === '"') { end = sql.indexOf(c, i + 1); end = end < 0 ? sql.length : end + 1; } else if (c === '$') {
      const tag = sql.slice(i, i + 66).match(/^\$(?:[A-Za-z_]\w{0,60})?\$/);
      if (tag) { end = sql.indexOf(tag[0], i + tag[0].length); end = end < 0 ? sql.length : end + tag[0].length; }
    }
    if (end > 0) { clean += sql.slice(i, end); i = end; continue; }
    if (c === ';') { push(i); i++; continue; }
    clean += c;
    i++;
  }
  push(sql.length);
  return out;
}

/** files: [{ path, text }] of the whole project. Returns [{ path, check, line, severity, detail }]. */
export function auditMigrations(files) {
  const folders = new Map();
  for (const f of files) {
    if (!isMigration(f.path) || typeof f.text !== 'string' || f.text.length > 2_000_000) continue;
    const root = f.path.slice(0, f.path.search(FOLDER) + f.path.match(FOLDER)[0].length);
    if (!folders.has(root)) folders.set(root, []);
    folders.get(root).push(f);
  }
  const out = [];
  for (const list of folders.values()) {
    list.sort((a, b) => a.path.localeCompare(b.path, 'en', { numeric: true }));
    // Lock behaviour below is PostgreSQL's. What deletes data or breaks the running app does so everywhere.
    const postgres = !list.slice(-60).some((f) => /AUTO_INCREMENT|ENGINE\s*=|AUTOINCREMENT|PRAGMA\s|\bDATETIME\b|`\w+`/i.test(noComments(f.text)));
    list.slice(-NEWEST).forEach((f, i, last) => {
      // The very first file of a folder builds the database from nothing.
      if (list.length === 1 || (i === 0 && last.length === list.length)) return;
      out.push(...auditOne(f, postgres));
    });
  }
  return out;
}

function auditOne(f, postgres) {
  const text = f.text.replace(/\r\n/g, '\n');
  const lineAt = (i) => text.slice(0, i).split('\n').length;
  const statements = sqlStatements(text);
  const fresh = new Set();
  for (const s of statements) {
    const m = s.text.match(new RegExp(String.raw`^CREATE\s+(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?${NAME}`, 'i'));
    if (m) fresh.add(plain(m[1]));
  }
  const found = new Map();
  const add = (check, s, what, severity) => {
    if (!found.has(check)) found.set(check, { line: lineAt(s.index), what: [], severity });
    const e = found.get(check);
    if (!e.what.includes(what)) e.what.push(what);
    if (severity === 'medium' || !severity) e.severity = severity;
  };
  const backed = /\bUPDATE\b/i.test(text);
  let open = false;
  for (const s of statements) {
    const t = s.text;
    if (/^(?:BEGIN|START\s+TRANSACTION)\b/i.test(t)) open = true;
    if (/^(?:COMMIT|END)\b/i.test(t)) open = false;
    let m;
    if (/\bCONCURRENTLY\b/i.test(t) && open && /^(?:CREATE|DROP|REINDEX)\b/i.test(t)) add('migration-concurrent-in-transaction', s, `\`${t.replace(/\s+/g, ' ').slice(0, 60)}\``);
    if ((m = t.match(new RegExp(String.raw`^DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?${NAME}`, 'i'))) && !fresh.has(plain(m[1])) && !/_(?:mv|view|tmp|temp|old|backup|bak)$/i.test(plain(m[1]))) add('migration-loses-data', s, `drops the table \`${show(m[1])}\``);
    if ((m = t.match(new RegExp(String.raw`^TRUNCATE\s+(?:TABLE\s+)?(?:ONLY\s+)?${NAME}`, 'i'))) && !fresh.has(plain(m[1]))) add('migration-loses-data', s, `empties the table \`${show(m[1])}\`${/\bCASCADE\b/i.test(t) ? ' and every table that refers to it' : ''}`);
    if ((m = t.match(new RegExp(String.raw`^DELETE\s+FROM\s+${NAME}`, 'i'))) && !/\bWHERE\b|\bUSING\b/i.test(t) && !fresh.has(plain(m[1]))) add('migration-loses-data', s, `deletes every row of \`${show(m[1])}\``);
    if (postgres && (m = t.match(new RegExp(String.raw`^CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY)[\s\S]{0,300}?\bON\s+(?:ONLY\s+)?${NAME}`, 'i'))) && !/\bCONCURRENTLY\b/i.test(t) && !fresh.has(plain(m[1]))) add('migration-locks-table', s, `builds an index on \`${show(m[1])}\` that blocks writes`);
    m = t.match(new RegExp(String.raw`^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?${NAME}\s+([\s\S]*)$`, 'i'));
    if (!m || fresh.has(plain(m[1]))) continue;
    const table = show(m[1]);
    if (/^RENAME\s+TO\b/i.test(m[2])) add('migration-breaks-running-app', s, `renames the table \`${table}\``);
    for (const part of parts(m[2])) {
      let c;
      if ((c = part.match(/^RENAME\s+(?:COLUMN\s+)?("[^"]+"|\w+)\s+TO\b/i)) && !/^(?:to|constraint)$/i.test(c[1])) add('migration-breaks-running-app', s, `renames \`${table}.${show(c[1])}\``);
      if ((c = part.match(/^DROP\s+(?:COLUMN\s+)?(?:IF\s+EXISTS\s+)?("[^"]+"|\w+)/i)) && !/^(?:constraint|index|primary|foreign|default|not|partition)$/i.test(c[1])) add('migration-loses-data', s, `drops the column \`${table}.${show(c[1])}\``);
      if ((c = part.match(/^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?("[^"]+"|\w+)\s+([\s\S]*)$/i)) && !/^(?:constraint|primary|foreign|unique|check|index|key|partition|exclude)$/i.test(c[1])) {
        if (/\bNOT\s+NULL\b/i.test(c[2]) && !/\bDEFAULT\b|\bGENERATED\b|\bIDENTITY\b|\b(?:BIG|SMALL)?SERIAL\b/i.test(c[2])) add('migration-fails-on-existing-rows', s, `adds the required column \`${table}.${show(c[1])}\` without a default`);
        else if (postgres && /\bDEFAULT\s+(?:\w+\.)?(?:gen_random_uuid|uuid_generate_v\w+|random|clock_timestamp|nextval)\s*\(/i.test(c[2])) add('migration-locks-table', s, `rewrites \`${table}\` to give each row its own \`${show(c[1])}\``);
      }
      if (!postgres) continue;
      if (/^ADD\s+(?:CONSTRAINT\s+\S+\s+)?(?:FOREIGN\s+KEY|CHECK)\b/i.test(part) && !/\bNOT\s+VALID\b/i.test(part)) add('migration-locks-table', s, `checks every row of \`${table}\` for a new ${/FOREIGN/i.test(part) ? 'foreign key' : 'check'}`);
      if (/^ADD\s+(?:CONSTRAINT\s+\S+\s+)?UNIQUE\s*\(/i.test(part)) add('migration-locks-table', s, `builds a unique constraint on \`${table}\``);
      if ((c = part.match(/^ALTER\s+(?:COLUMN\s+)?("[^"]+"|\w+)\s+(?:SET\s+DATA\s+)?TYPE\s+([\w ]+)/i)) && !/^(?:text|varchar)\b/i.test(c[2])) add('migration-locks-table', s, `rewrites \`${table}\` to change the type of \`${show(c[1])}\``);
      if ((c = part.match(/^ALTER\s+(?:COLUMN\s+)?("[^"]+"|\w+)\s+SET\s+NOT\s+NULL/i)) && !backed && !/VALIDATE\s+CONSTRAINT/i.test(text)) add('migration-fails-on-existing-rows', s, `makes \`${table}.${show(c[1])}\` required without filling the empty ones first`);
    }
  }
  return [...found].map(([check, e]) => ({ path: f.path, check, line: e.line, severity: e.severity || MIGRATION_CHECKS[check].severity, detail: `This migration ${e.what.slice(0, 4).join(', ')}${e.what.length > 4 ? ` and ${e.what.length - 4} more` : ''}.` }));
}

/** The actions of one ALTER TABLE, split at commas outside brackets and quotes. */
function parts(s) {
  const out = [];
  let depth = 0;
  let q = null;
  let from = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) { if (c === q) q = null; } else if (c === "'" || c === '"') q = c;
    else if (c === '(') depth++;
    else if (c === ')') depth--;
    else if (c === ',' && depth === 0) { out.push(s.slice(from, i).trim()); from = i + 1; }
  }
  out.push(s.slice(from).trim());
  return out;
}
