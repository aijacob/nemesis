// How the code behaves under load, on a retry and when two requests arrive at once. These are the faults that pass
// every test on a laptop: money spent twice, a webhook handled twice, one user's page served to another, a queue that
// loops for ever, a server that waits for a dead API until it stops answering.
//
// Reads one file at a time. The function around a match decides, not the line: a retry loop is only wrong when nothing
// in the loop waits, and a read followed by a write is only a race when nothing locks the row.

/** key -> severity, title, cwe, why it matters, how to fix it. The CLI and the docs both read this table. */
export const RUNTIME_CHECKS = {
  // ---------- two requests at once ----------
  'lost-update': { severity: 'medium', cwe: 'CWE-362', title: 'Two requests at once can spend the same balance', why: 'The value is read, changed in code and written back. Two requests that read it at the same moment both succeed, and one change disappears. Attackers send twenty at once on purpose.', fix: 'Let the database do the arithmetic and the check in one statement: `UPDATE ... SET balance = balance - $1 WHERE id = $2 AND balance >= $1`, then look at the number of changed rows. In Prisma: `updateMany({ where: { id, balance: { gte: amount } }, data: { balance: { decrement: amount } } })`. Or lock the row with `SELECT ... FOR UPDATE` in a transaction.' },
  'browser-sets-balance': { severity: 'high', cwe: 'CWE-602', title: 'Browser decides the balance or the plan', why: 'This runs on the visitor\'s own machine. Whoever opens the developer tools can send any number of credits or a paid plan, and a policy that lets people edit their own row allows it.', fix: 'Change it on the server only: in a webhook, an Edge Function or a database function that checks the payment. Then stop users from changing it: `REVOKE UPDATE ON profiles FROM authenticated; GRANT UPDATE (full_name, avatar_url) ON profiles TO authenticated;`. Taking away only the one column does nothing while the whole table is granted.' },
  'shared-request-state': { severity: 'high', cwe: 'CWE-488', title: 'One user\'s data kept in a variable all users share', why: 'A variable outside the handler lives as long as the server. While one request waits, another overwrites it, so a user can be treated as someone else.', fix: 'Keep it in the handler and pass it on, put it on the request object, or use AsyncLocalStorage (Python: contextvars).' },
  'writes-not-atomic': { severity: 'low', cwe: 'CWE-662', title: 'Related writes without a transaction', why: 'If the second write fails, the first one stays: an order without its payment, credits taken for nothing.', fix: 'Put the writes in one transaction (`prisma.$transaction`, `BEGIN ... COMMIT`, or one database function on Supabase).' },
  'lock-no-expiry': { severity: 'medium', cwe: 'CWE-667', title: 'Lock that is never released after a crash', why: 'If the process dies while it holds the lock, nobody can take it again and the job stops until someone deletes the key by hand.', fix: 'Set the expiry in the same command: `SET key token NX PX 30000`.' },
  'lock-released-by-anyone': { severity: 'low', cwe: 'CWE-667', title: 'Lock deleted without checking who holds it', why: 'When the job takes longer than the lock lasts, it deletes the lock of the next job, and two run at once.', fix: 'Store a random token in the lock and delete it only when the token still matches, in one Lua script, or use a library such as Redlock.' },
  // ---------- doing it twice ----------
  'webhook-replay': { severity: 'medium', cwe: 'CWE-294', title: 'Webhook handled again when it is sent again', why: 'Payment providers send the same event more than once by design. Here each delivery adds credits, creates a record or sends mail again.', fix: 'Save the event id in a table with a unique index before doing the work, in the same transaction, and answer 200 when it is already there.' },
  'webhook-no-replay-window': { severity: 'medium', cwe: 'CWE-294', title: 'Signed webhook accepted however old it is', why: 'The signature is checked but not the age of the message, so a copied request can be sent again for ever.', fix: 'Refuse messages whose signed timestamp is more than 5 minutes away from the server\'s clock.' },
  'retry-charges-twice': { severity: 'high', cwe: 'CWE-837', title: 'Payment retried without an idempotency key', why: 'When the answer is lost on the way, the charge has already happened. The retry charges the customer again.', fix: 'Make one key per order, outside the loop, and send it with each try (`{ idempotencyKey }` in Stripe).' },
  'payment-no-idempotency-key': { severity: 'low', cwe: 'CWE-837', title: 'Payment created without an idempotency key', why: 'A double click, a client retry or a lost answer can create the payment twice.', fix: 'Pass a key made from your own order id: `stripe.paymentIntents.create(params, { idempotencyKey: order.id })`.' },
  'queue-poison-loop': { severity: 'medium', cwe: 'CWE-835', title: 'Failed message goes back in the queue for ever', why: 'A message that can never succeed is delivered again at once, thousands of times a minute, and blocks the ones behind it.', fix: 'Count the tries and send the message to a dead letter queue after about five (`nack(msg, false, false)` with a `deadLetterExchange`), and alert on that queue.' },
  'queue-failures-unseen': { severity: 'low', cwe: 'CWE-778', title: 'Failed background jobs go unnoticed', why: 'Nothing listens for jobs that failed, so a broken job is found by a customer.', fix: 'Add `worker.on(\'failed\', ...)` that reports the error, and set `attempts` with an exponential `backoff`.' },
  // ---------- failures nobody sees ----------
  'write-never-runs': { severity: 'medium', cwe: 'CWE-252', title: 'Database write that never happens', why: 'Prisma and Supabase send a query only when something awaits it. This line builds the query and throws it away, without an error.', fix: 'Put `await` in front of it.' },
  'write-error-ignored': { severity: 'low', cwe: 'CWE-252', title: 'Supabase write whose error is never looked at', why: 'supabase-js does not throw. When a policy or a constraint refuses the write, this line carries on and the user is told that it worked.', fix: 'Read the error: `const { error } = await supabase.from(...)...; if (error) throw error;`, or add `.throwOnError()`.' },
  'error-swallowed': { severity: 'low', cwe: 'CWE-390', title: 'Failed write or payment is silently ignored', why: 'The catch block does nothing, so an order that was not saved looks like one that was. You find out from the customer.', fix: 'Report the error (Sentry or your logger) and tell the caller, or throw it again.' },
  'crash-ignored': { severity: 'low', cwe: 'CWE-755', title: 'Server keeps going after a crash', why: 'After an uncaught exception the state of the process is unknown: locks held, answers never sent. Carrying on hides the bug and serves broken pages.', fix: 'Log the error, then `process.exit(1)` and let the host start a fresh one.' },
  'redirect-in-try': { severity: 'low', cwe: null, title: 'Next.js redirect caught as an error', why: '`redirect()` and `notFound()` work by throwing. Inside this try the catch block gets them, so the user stays on the page or sees an error.', fix: 'Call `redirect()` after the try block, or pass such errors on with `unstable_rethrow(error)` at the top of the catch.' },
  'task-may-vanish': { severity: 'low', cwe: null, title: 'Background task that Python may throw away', why: 'The event loop keeps only a weak reference to a task. Without one of your own it can be collected in the middle of its work, without an error.', fix: 'Keep it in a set until it is done (`tasks.add(t); t.add_done_callback(tasks.discard)`), or use a TaskGroup.' },
  // ---------- waiting ----------
  'call-no-timeout': { severity: 'low', cwe: 'CWE-400', title: 'Call to another service without a timeout', why: 'When that service hangs, every request here that needs it hangs too, until the server has no free connections and is down as well.', fix: 'Set a limit on every outgoing call: `fetch(url, { signal: AbortSignal.timeout(10_000) })`, `axios.create({ timeout: 10_000 })`, `requests.get(url, timeout=10)`.' },
  'server-no-timeout': { severity: 'low', cwe: 'CWE-400', title: 'Web server without timeouts', why: 'Clients that send one byte a minute keep connections open for ever. A few hundred of them take the server down.', fix: 'Go: use `http.Server` with `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout` and `IdleTimeout`. Node: keep the default `requestTimeout` and `headersTimeout`.' },
  'retry-no-backoff': { severity: 'low', cwe: 'CWE-400', title: 'Retry without a pause', why: 'All tries are used up in a few milliseconds, while the other service is still down, and the extra traffic keeps it down.', fix: 'Wait longer after each try and add some chance: `await sleep(Math.random() * 2 ** attempt * 200)`. Stop after about five tries, and do not retry 4xx answers other than 429.' },
  'retry-forever': { severity: 'medium', cwe: 'CWE-835', title: 'Retry loop with no end and no pause', why: 'When the call keeps failing, this loop runs at full speed for ever and takes the server with it.', fix: 'Count the tries, wait longer after each one, and give up with an error.' },
  'call-in-transaction': { severity: 'low', cwe: 'CWE-667', title: 'Outside call while a database transaction is open', why: 'Rows stay locked and a connection stays taken for as long as the other service needs. The call also cannot be undone when the transaction is rolled back.', fix: 'Do the outside call before or after the transaction. When both must happen, save a job in the same transaction and let a worker make the call (the outbox pattern).' },
  'event-loop-blocked': { severity: 'low', cwe: 'CWE-400', title: 'Slow work that stops the whole server', why: 'This call blocks the one thread that serves everybody. While it runs, no other request gets an answer.', fix: 'Use the async version (`bcrypt.hash`, `scrypt`, `execFile`), or in Python `await asyncio.sleep`, httpx, or a plain `def` route.' },
  // ---------- running out ----------
  'client-per-request': { severity: 'medium', cwe: 'CWE-400', title: 'New database connection pool for every request', why: 'Every request opens its own connections. A little traffic is enough to reach the database\'s limit, and then nothing works.', fix: 'Create the client once outside the handler and reuse it. On serverless also use a pooler (PgBouncer, Supavisor, Neon pooling, Prisma Accelerate).' },
  'memory-grows': { severity: 'low', cwe: 'CWE-401', title: 'In-memory store that only grows', why: 'Entries are added per request or per visitor and never removed. The server slows down, then crashes, and anyone can speed that up with random keys.', fix: 'Remove entries after a time and set a maximum size (`lru-cache` with `max` and `ttl`), or keep them in Redis with an expiry.' },
  'session-in-memory': { severity: 'medium', cwe: 'CWE-401', title: 'Login sessions kept in server memory', why: 'Without a `store`, express-session uses one that leaks memory and is not meant for production. Every deploy logs everyone out, and with two servers people are logged out at random.', fix: 'Set `store` to Redis or your database (`connect-redis`, `connect-pg-simple`).' },
  'stream-no-cleanup': { severity: 'medium', cwe: 'CWE-772', title: 'Live stream that keeps running after the visitor left', why: 'The timer or subscription is never stopped, so every page reload adds one more, for ever.', fix: 'Stop it when the connection closes: `req.on(\'close\', ...)`, `request.signal.addEventListener(\'abort\', ...)`, or `cancel()` of the ReadableStream.' },
  'effect-no-cleanup': { severity: 'low', cwe: 'CWE-772', title: 'Timer or connection left open by a component', why: 'Each time the component appears it starts another one, so the page gets slower and sends more and more requests.', fix: 'Return a function from the effect that calls `clearInterval`, `close()` or `removeEventListener`.' },
  'body-no-limit': { severity: 'medium', cwe: 'CWE-770', title: 'Request body read without a size limit', why: 'One request with a body of a few gigabytes fills the memory and stops the server.', fix: 'Count the bytes and stop with 413 above your limit, or use a parser with a `limit` of about 1 MB.' },
  'unbounded-query': { severity: 'low', cwe: 'CWE-770', title: 'Request loads a whole table', why: 'Fine with ten rows. With a hundred thousand it is slow, expensive and can stop the server.', fix: 'Add a limit and a cursor (`take: 50`, `LIMIT 50`), and select only the columns you show.' },
  'query-in-loop': { severity: 'low', cwe: 'CWE-1073', title: 'Database query inside a loop (N+1)', why: 'A list of 200 items makes 200 round trips to the database. It is the most common reason an app becomes slow as it grows.', fix: 'Load everything in one query with `include`, a join, `WHERE id IN (...)`, or in Django `select_related` and `prefetch_related`.' },
  'unbounded-fan-out': { severity: 'low', cwe: 'CWE-770', title: 'As many outside calls at once as there are items', why: '`Promise.all` over a list starts every call together. A long list hits the rate limit of the other service, or your own memory and bill.', fix: 'Limit how many run at once (`p-limit`, batches of 10), or put the items in a queue.' },
  'fast-polling': { severity: 'low', cwe: 'CWE-400', title: 'Page asks the server for news every moment', why: 'Every open tab sends a request every second or two, also in the background. A thousand visitors are half a million requests an hour, and you pay for each.', fix: 'Poll every 15 to 30 seconds and stop while the tab is hidden, or use Server-Sent Events or a WebSocket.' },
  // ---------- caching ----------
  'cache-never-expires': { severity: 'low', cwe: 'CWE-770', title: 'Cache entry without an expiry', why: 'It stays until someone deletes it: visitors keep seeing old data, and Redis fills up until it refuses writes or throws away other keys.', fix: 'Give every cache key a lifetime: `redis.set(key, value, \'EX\', 300)` or `{ ex: 300 }`.' },
  'private-page-cached': { severity: 'high', cwe: 'CWE-524', title: 'Personal answer marked as cacheable for everyone', why: 'The answer depends on who is signed in, but the header (or the cache) lets a CDN keep it and hand it to the next visitor.', fix: 'Send `Cache-Control: private, no-store` on anything that depends on the user. Put the user id in the key of a server-side cache.' },
  // ---------- live connections ----------
  'websocket-no-auth': { severity: 'medium', cwe: 'CWE-306', title: 'WebSocket server that lets anyone connect', why: 'The login check of your pages does not cover sockets. Anyone who knows the address can connect, listen and send.', fix: 'Check the session or a short-lived token during the upgrade (`handleUpgrade`, `io.use`), close with 4401 when it is missing, and check rights again on every message.' },
  'websocket-no-origin-check': { severity: 'medium', cwe: 'CWE-1385', title: 'WebSocket trusts the cookie but not the origin', why: 'Browsers send cookies with a socket opened by any website, so another site can open one as your user.', fix: 'Compare the `Origin` header with your own address during the upgrade, or use a token that the page has to send.' },
  'websocket-no-size-limit': { severity: 'low', cwe: 'CWE-770', title: 'WebSocket messages up to 100 MB accepted', why: 'That is the default of `ws`. A few clients sending the largest message fill the memory.', fix: 'Set `maxPayload` (64 KB is enough for most apps) and limit messages per second.' },
  'message-from-anywhere': { severity: 'medium', cwe: 'CWE-346', title: 'Page obeys messages from any other site', why: 'Any page that embeds or opens yours can send it a message. Without a look at the sender it does what the message says.', fix: 'Start the handler with `if (event.origin !== \'https://your-site.example\') return;`.' },
  // ---------- endpoints and settings ----------
  'get-changes-data': { severity: 'medium', cwe: 'CWE-650', title: 'Opening a link changes data', why: 'Browsers, link previews, mail scanners and search engines open GET addresses on their own, and a picture on another site can do it as your signed-in user. Each time, this runs.', fix: 'Do the change in a POST (or a Server Action), and let GET only read.' },
  'dev-server-in-production': { severity: 'medium', cwe: 'CWE-489', title: 'Development server used in production', why: 'It is slow, serves one visitor at a time or rebuilds on each request, and shows source code and stack traces.', fix: 'Build first and start the real server: `next build` and `next start`, `vite build` behind a web server, `gunicorn` or `uvicorn` without `--reload`.' },
  'cron-endpoint-open': { severity: 'medium', cwe: 'CWE-306', title: 'Scheduled job anyone can start', why: 'The address of a cron route is easy to guess. Anyone can run the job as often as they like: mails, charges, AI calls.', fix: 'Compare the `Authorization` header with `Bearer ${process.env.CRON_SECRET}` and answer 401 otherwise. Make the job skip when another run is still going.' },
  'sms-no-rate-limit': { severity: 'medium', cwe: 'CWE-799', title: 'Text messages without a limit', why: 'Fraudsters use such endpoints to send thousands of messages to expensive numbers they earn from. You pay the bill.', fix: 'Limit by phone number, by address and per day in total, allow only the countries you serve, and turn on your provider\'s fraud guard.' },
  'auth-bypass-switch': { severity: 'medium', cwe: 'CWE-489', title: 'Setting that turns a security check off', why: 'One wrong variable in production opens the app, and nothing on screen shows it.', fix: 'Remove the switch, or make it impossible in production: `if (process.env.NODE_ENV !== \'production\' && ...)`, and stop at start-up when it is set there.' },
  'oauth-no-state': { severity: 'high', cwe: 'CWE-352', title: 'OAuth sign-in without a state value', why: 'Without it an attacker can finish a login they started in someone else\'s browser, and link their own account to the victim\'s.', fix: 'Make a random `state`, keep it in an HttpOnly cookie, compare it in the callback, and use PKCE. A library such as Auth.js, Arctic or openid-client does this for you.' },
  'oauth-no-pkce': { severity: 'medium', cwe: 'CWE-287', title: 'OAuth in the browser or app without PKCE', why: 'A public client cannot keep a secret, so whoever catches the code can trade it for the user\'s token.', fix: 'Send `code_challenge` with `code_challenge_method=S256`, and the verifier when you trade the code.' },
  'jwt-algorithm-not-pinned': { severity: 'low', cwe: 'CWE-347', title: 'Token check accepts any algorithm', why: 'The token itself then says how it wants to be checked. With older libraries or a public key that has been enough to forge one.', fix: 'Name the algorithm you use: `jwt.verify(token, key, { algorithms: [\'HS256\'] })`.' },
  'clock-tolerance-wide': { severity: 'low', cwe: 'CWE-613', title: 'Expired tokens accepted for a long time', why: 'The tolerance is there for clocks that differ by seconds. This much keeps stolen tokens alive after they expired.', fix: 'Use 30 to 60 seconds, and keep the server\'s clock in sync with NTP.' },
  'proxy-trusted-blindly': { severity: 'medium', cwe: 'CWE-348', title: 'Visitor can choose their own IP address', why: 'Trusting every proxy means the first address in X-Forwarded-For counts, and the visitor writes that one. Rate limits and IP blocks no longer work.', fix: 'Set the number of proxies you really have (`app.set(\'trust proxy\', 1)`) or their addresses.' },
  'grpc-no-tls': { severity: 'medium', cwe: 'CWE-319', title: 'gRPC without encryption', why: 'Calls and their tokens travel readable, and nobody checks that the other side is who it says it is.', fix: 'Use TLS credentials, or mutual TLS between your own services.' },
  'schema-auto-sync': { severity: 'medium', cwe: null, title: 'App changes the database schema by itself', why: 'A renamed field is a dropped column to this setting: the data in it is gone at the next start, without a question.', fix: 'Turn it off outside development and use migrations that you review and can undo.' },
  'schema-push-on-deploy': { severity: 'medium', cwe: null, title: 'Deploy pushes the schema instead of running migrations', why: 'There is no history, no review and no way back, and a rename can drop a column with everything in it.', fix: 'Run `prisma migrate deploy` or `drizzle-kit migrate` in the deploy step, and keep `push` for local work.' },
  'internals-exposed': { severity: 'high', cwe: 'CWE-497', title: 'Internal monitoring pages open to everyone', why: 'These pages show memory, settings, environment values and routes, sometimes a full memory dump with passwords in it.', fix: 'Expose only `health`, and serve the rest on an internal port or behind a login.' },
};

const JS = new Set(['js', 'ts']);
const SKIP = /(?:^|\/)(?:__tests__|__mocks__|tests?|specs?|e2e|cypress|playwright|fixtures?|mocks?|stories|seeds?|scripts?|examples?|samples?|benchmarks?|demos?|docs?|migrations?|\.github|public|static|vendor)\/|\.(?:test|spec|stories|d|config|min)\.[cm]?[jt]sx?$|(?:^|\/)(?:test_\w+|\w+_test|conftest|seed\w*|setup)\.\w+$|[-.](?:integration|unit|e2e)-?test\.|(?:^|\/)(?:management\/commands\/|manage\.py$)/i;
const MAX_FILE = 400_000;
const MAX_LINE = 4000;
const MAX_BLOCK = 60_000;

/** Browser code. Callers that know the project better can say so themselves. */
export const looksClient = (path, code) => /^\s*['"]use client['"]/.test(code) || ((/\.(?:vue|svelte|tsx|jsx)$/.test(path) || /(?:^|\/)(?:hooks|components|composables|stores?)\//.test(path)) && !/(?:^|\/)(?:api|server|routes?|functions)\//.test(path) && !/['"]use server['"]/.test(code));

/** [{ check, line, severity, detail }] for a source file, a package manifest or a settings file. */
export function auditRuntime(path, lang, source, { client } = {}) {
  if (typeof source !== 'string' || source.length > MAX_FILE || !source.trim()) return [];
  const out = [];
  const starts = [0];
  for (let i = 0; i < source.length; i++) if (source.charCodeAt(i) === 10) starts.push(i + 1);
  const lineAt = (i) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= i) lo = mid; else hi = mid - 1; }
    return lo + 1;
  };
  const add = (check, index, detail, severity) => out.push({ check, line: lineAt(index), severity: severity || RUNTIME_CHECKS[check].severity, detail });
  if (auditSettings(path, lang, source, add)) return out;
  if (SKIP.test(path)) return [];
  if (starts.some((s, i) => (starts[i + 1] ?? source.length) - s > MAX_LINE)) return [];
  if (JS.has(lang)) {
    const code = blankJs(source);
    auditJs(path, code, client ?? looksClient(path, source), add);
  } else if (lang === 'py') auditPython(path, blankPython(source), add);
  else if (lang === 'go') auditGo(blankJs(source), add);
  else if (lang === 'php') auditPhp(blankJs(source), add);
  return out;
}

// ---------- reading ----------
/** Comments become spaces, so positions stay the same. */
function blankJs(src) {
  const out = src.split('');
  const n = src.length;
  const stack = [];
  let depth = 0;
  let i = 0;
  const template = () => {
    while (i < n && src[i] !== '`') {
      if (src[i] === '\\') { i += 2; continue; }
      if (src[i] === '$' && src[i + 1] === '{') { stack.push(depth++); i += 2; return; }
      i++;
    }
    i++;
  };
  while (i < n) {
    const c = src[i];
    if (c === '/' && src[i + 1] === '/' && src[i - 1] !== ':') { while (i < n && src[i] !== '\n') out[i++] = ' '; continue; }
    if (c === '/' && src[i + 1] === '*') {
      const e = src.indexOf('*/', i + 2);
      const end = e < 0 ? n : e + 2;
      for (; i < end; i++) if (src[i] !== '\n') out[i] = ' ';
      continue;
    }
    if (c === '"' || c === "'") { i++; while (i < n && src[i] !== c && src[i] !== '\n') i += src[i] === '\\' ? 2 : 1; i++; continue; }
    if (c === '`') { i++; template(); continue; }
    if (c === '{') depth++;
    if (c === '}') { depth--; if (stack.length && stack[stack.length - 1] === depth) { stack.pop(); i++; template(); continue; } }
    i++;
  }
  return out.join('');
}

function blankPython(src) {
  const wipe = (s) => s.replace(/[^\n]/g, ' ');
  return src
    .replace(/^[ \t]*[rRbBuUfF]{0,2}("""|''')[\s\S]*?\1/gm, wipe)
    .split('\n').map((line) => {
      let q = null;
      for (let i = 0; i < line.length; i++) {
        const c = line[i];
        if (q) { if (c === '\\') i++; else if (c === q) q = null; } else if (c === '"' || c === "'") q = c;
        else if (c === '#') return line.slice(0, i) + ' '.repeat(line.length - i);
      }
      return line;
    }).join('\n');
}

const NOT_A_FUNCTION = /\b(?:if|for|while|switch|catch|with)\s*$/;

/** Matching brackets and the functions of a file, found in one pass. */
function shape(code) {
  const pair = new Map();
  const opened = [];
  let q = null;
  for (let i = 0; i < code.length; i++) {
    const c = code[i];
    if (q) { if (c === '\\') i++; else if (c === q || (c === '\n' && q !== '`')) q = null; continue; }
    if (c === '"' || c === "'" || c === '`') q = c;
    else if (c === '{' || c === '(' || c === '[') opened.push(i);
    else if (c === '}' || c === ')' || c === ']') {
      const want = c === '}' ? '{' : c === ')' ? '(' : '[';
      while (opened.length && code[opened[opened.length - 1]] !== want) opened.pop();
      if (opened.length) pair.set(opened.pop(), i);
    }
  }
  const back = new Map([...pair].map(([a, b]) => [b, a]));
  const functions = [];
  for (const [open, close] of pair) {
    if (code[open] !== '{') continue;
    const before = code.slice(Math.max(0, open - 200), open);
    const arrow = /=>\s*$/.test(before);
    // `name(args): Type {`
    const head = before.match(/\)\s*(?::\s*[\w<>[\]|., $]{1,120})?\s*$/);
    if (!arrow && !head) continue;
    const from = open - before.length;
    let end = from + (arrow ? before.search(/=>\s*$/) : head.index);
    if (arrow) { const t = code.slice(Math.max(0, end - 160), end).match(/\)\s*(?::\s*[\w<>[\]|., $]{1,120})?\s*$/); if (t) end = end - t[0].length; }
    const start = back.get(end);
    const name = start === undefined ? code.slice(Math.max(0, end - 40), end).match(/([\w$]+)\s*$/)?.[1] || '' : null;
    const lead = code.slice(Math.max(0, (start ?? end) - 120), start ?? end);
    if (!arrow && NOT_A_FUNCTION.test(lead)) continue;
    functions.push({ open, close, params: start === undefined ? name : code.slice(start + 1, end), name: (lead.match(/(?:function\s*\*?\s*|(?:const|let|var)\s+|\b)([\w$]+)\s*(?:<[^<>]*>)?\s*(?::[^=]{0,80})?(?:=\s*(?:async\s*)?)?$/) || [])[1] || '', lead });
  }
  functions.sort((a, b) => a.open - b.open);
  return {
    pair,
    back,
    functions,
    around: (i) => functions.filter((f) => f.open < i && i < f.close && f.close - f.open < MAX_BLOCK),
    /** Text of the innermost function around a position that is not a tiny callback, else the file. */
    scope(i) {
      const list = this.around(i);
      const f = list.length ? list[list.length - 1] : null;
      return f || { open: 0, close: Math.min(code.length, MAX_BLOCK), params: '', name: '', lead: '', file: true };
    },
    /** The outermost function: a handler with everything that happens in it. */
    outer(i) {
      return this.around(i).find((f) => !/\b(?:describe|class)\b/.test(f.lead)) || this.scope(i);
    },
    args(open) {
      const close = pair.get(open);
      return close === undefined || close - open > MAX_BLOCK ? code.slice(open + 1, open + 1500) : code.slice(open + 1, close);
    },
  };
}

const ASKS = /\b(?:req|request|ctx|context|c|event|res|reply|socket)\b/;
const isHandler = (f) => ASKS.test((f.params || '').split(/[,:]/)[0]) || /^(?:GET|POST|PUT|PATCH|DELETE|handler|loader|action|onRequest(?:Get|Post)?)$/.test(f.name);
const COUNTER = String.raw`\w*(?:balance|credits?|wallet|stock|inventory|quantity|points|seats|uses|usage|remaining|coins|funds|spent)\w*`;
const MONEY = /balance|credit|wallet|coins|funds|spent/i;
const LOCKED = /FOR\s+UPDATE|for_update|forUpdate|\.lock\s*\(|LOCK\s+IN|setLock|Serializable|SERIALIZABLE|optimistic|\bversion\b|advisory|redlock|acquireLock|withLock|mutex|\bF\(/i;
const WRITE_CALL = /\.(?:update|updateOne|updateMany|upsert|set|patch|findByIdAndUpdate|findOneAndUpdate|updateById)\s*\(/;
const RATE = /rate.?limit|ratelimit|throttl|limiter|too.?many|\b429\b|captcha|turnstile|attempts/i;
const WAITS = /sleep|delay|backoff|\bwait|setTimeout|retry-after|p-?retry/i;
const OUTSIDE = /(?<![\w.])fetch\s*\(|\baxios\b|\bgot\s*[.(]|\bstripe\.\w+(?:\.\w+)*\.\w+\s*\(|\bresend\.\w|\bsendMail\s*\(|\bsend\w*Email\s*\(|\bopenai\.\w|\banthropic\.\w|\btwilio\w*\.\w|sgMail\.send/;
const CHARGE = /\bstripe\.(?:paymentIntents|charges|transfers|payouts|refunds|invoiceItems)\.create\s*\(/g;

// ---------- JavaScript and TypeScript ----------
function auditJs(path, code, client, add) {
  const s = shape(code);
  const each = function* (re) { for (const m of code.matchAll(re)) yield m; };
  const once = (check, index, detail, severity) => { if (!seen.has(check)) { seen.add(check); add(check, index, detail, severity); } };
  const seen = new Set();
  const text = (f) => code.slice(f.open, f.close);

  function lostWrites() {
    for (const m of each(/^[ \t]*(?:(?:prisma|this\.prisma|ctx\.prisma)\.\w+\.(?:create|update|delete|upsert)(?:Many)?|(?:await\s+)?\w*supabase\w*\s*\.from\(\s*['"][\w.]+['"]\s*\)\s*\.(?:insert|update|delete|upsert))\s*\(/gim)) {
      const f = s.scope(m.index);
      if (f.file) continue;
      const open = m.index + m[0].length - 1;
      // Follow the chain to its end: `.eq(...).select().single()`.
      let end = s.pair.get(open);
      for (let guard = 0; end !== undefined && guard < 20; guard++) {
        const more = code.slice(end + 1, end + 200).match(/^\s*\??\.\s*(\w+)\s*\(/);
        if (!more) break;
        end = s.pair.get(end + more[0].length);
      }
      if (end === undefined) continue;
      const chain = code.slice(m.index, end + 1);
      const before = code.slice(Math.max(0, m.index - 80), m.index).trimEnd();
      // Part of a larger expression: an argument, an array, a returned or assigned value, an arrow without braces.
      if (!/(?:^|[;{}])$/.test(before) && !/\)$/.test(before) || /=>\s*$|\b(?:return|await|yield)$/.test(before)) continue;
      if (!/^\s*(?:;|\n|\}|$)/.test(code.slice(end + 1, end + 40)) || /\.(?:then|catch|finally)\s*\(/.test(chain)) continue;
      const table = chain.match(/from\(\s*['"]([\w.]+)/)?.[1] || chain.match(/prisma\.(\w+)/)?.[1];
      if (!/^\s*await\b/.test(chain)) add('write-never-runs', m.index + m[0].search(/\S/), `The write to \`${table}\` has no \`await\`.`);
      else if (!/throwOnError/.test(chain + code.slice(0, 3000))) once('write-error-ignored', m.index + m[0].search(/\S/), `The result of the write to \`${table}\` is thrown away.`, /order|payment|invoice|balance|credit|wallet|subscription|profile|user|member/i.test(table) ? 'medium' : 'low');
    }
  }

  if (client) {
    if (!/(?:^|[/_-])admin/i.test(path)) for (const m of each(/(?:\.from(?:\s+as\s+\w+\s*\))?\(\s*['"](\w+)['"]\s*\)\s*\.(?:update|upsert)|\b(?:updateDoc|setDoc))\s*\(/g)) {
      const args = s.args(m.index + m[0].length - 1);
      const field = args.match(/(?:^|[{,\s])['"]?(\w*credits|\w*balance|subscription_?(?:status|plan|tier|type|end_date)|is_?(?:premium|pro|paid|subscribed))['"]?\s*:\s*(?!false\b|null\b)/i);
      if (field) once('browser-sets-balance', m.index, `\`${field[1]}\`${m[1] ? ` in \`${m[1]}\`` : ''} is written from a page.`);
    }
    lostWrites();
    for (const m of each(/\buse(?:Layout)?Effect\s*\(/g)) {
      const args = s.args(m.index + m[0].length - 1);
      const hold = args.match(/\bsetInterval\s*\(|new\s+(?:WebSocket|EventSource)\s*\(/);
      if (hold && !/clearInterval|\.close\s*\(|AbortController|\bcleanup\b/.test(args) && !/return\s+(?:\(\s*\)\s*=>|function|\w+\s*;?\s*\})/.test(args)) add('effect-no-cleanup', m.index, `The effect starts \`${hold[0].replace(/\s*\($/, '')}\` and never stops it.`);
    }
    for (const m of each(/\bsetInterval\s*\(/g)) {
      const args = s.args(m.index + m[0].length - 1);
      const every = Number((args.match(/,\s*(\d[\d_]*)\s*,?\s*$/) || [])[1]?.replace(/_/g, ''));
      if (every > 0 && every < 3000 && /(?<![\w.])fetch\s*\(|axios|refetch|mutate\s*\(|router\.refresh|\.from\s*\(\s*['"]/.test(args)) add('fast-polling', m.index, `A request every ${every} ms.`);
    }
    for (const m of each(/\b(?:refetchInterval|refreshInterval|pollInterval|pollingInterval)\s*:\s*(\d[\d_]*(?:\s*\*\s*\d[\d_]*)*)/g)) {
      const every = m[1].replace(/_/g, '').split('*').reduce((a, x) => a * Number(x), 1);
      if (every > 0 && every < 3000) add('fast-polling', m.index, `\`${m[0]}\``);
    }
    oauth(path, code, true, add);
    messages();
    return;
  }
  messages();

  function messages() {
    for (const m of each(/\b(?:window|globalThis|self)?\.?addEventListener\s*\(\s*['"]message['"]\s*,\s*/g)) {
      if (/(?:worker|port|channel|socket|ws|parentPort|\bsw|serviceWorker|es|source|eventSource)\w*\.addEventListener/i.test(code.slice(Math.max(0, m.index - 20), m.index + 30)) || /importScripts|DedicatedWorker|ServiceWorker/.test(code)) continue;
      const handler = s.args(code.indexOf('(', m.index));
      const named = handler.match(/^\s*['"]message['"]\s*,\s*([\w$]+)\s*(?:,|$)/);
      const body = named ? (s.functions.filter((f) => f.name === named[1]).map(text)[0] || '') : handler;
      if (!body || /\borigin\b|\.source\b|isTrusted/.test(body) || !/\.data\b|\bdata\b/.test(body)) continue;
      add('message-from-anywhere', m.index, 'The `message` handler never looks at `event.origin`.');
    }
  }

  // ---------- races ----------
  const race = (index, name, how) => {
    const f = s.outer(index);
    const body = text(f);
    if (LOCKED.test(body)) return;
    add('lost-update', index, how, MONEY.test(name) ? 'high' : 'medium');
  };
  for (const m of each(new RegExp(String.raw`\b(${COUNTER})\s*:\s*(?:\w+(?:\.\w+)?\s*\(\s*)?\(?\s*([\w$]+)((?:\??!?\.[\w$]+){0,3}?)\??!?\.\1\b\s*!?\s*\)?(?:\s*(?:\?\?|\|\|)\s*0\s*\)?)?\s*\)?\s*[-+]\s*[\w$(]`, 'gi'))) {
    const statement = code.slice(Math.max(0, m.index - 600), m.index);
    const call = statement.slice(Math.max(statement.lastIndexOf(';'), statement.lastIndexOf('await ')) + 1);
    if (!WRITE_CALL.test(call) || /\b(?:reduce|useState)\b/.test(call)) continue;
    if (!fetched(text(s.outer(m.index)), m[2]) && !/\b(?:data|rows?)\b/.test(m[2])) continue;
    race(m.index, m[1], `\`${m[1]}\` is written as the value read earlier from \`${m[2]}\`, plus or minus the change.`);
  }
  for (const m of each(new RegExp(String.raw`\b(?:const|let)\s+([\w$]+)\s*=\s*[^;\n]{0,80}?\b([\w$]+)(?:\??!?\.[\w$]+){0,2}?\??!?\.(${COUNTER})\b[^;\n]{0,20}?[^=><!?]\s[-+]\s[^;\n]{1,80}`, 'gi'))) {
    const f = s.outer(m.index);
    const rest = code.slice(m.index + m[0].length, f.close);
    const write = rest.match(new RegExp(String.raw`\b${esc(m[3])}\s*:\s*${esc(m[1])}\b`)) || (m[1] === m[3] && rest.match(new RegExp(String.raw`\{[^{}]{0,200}\b${esc(m[1])}\s*[,}]`)));
    if (!write || !fetched(text(f), m[2])) continue;
    const before = rest.slice(Math.max(0, write.index - 400), write.index + 1);
    if (!WRITE_CALL.test(before.slice(before.lastIndexOf(';') + 1))) continue;
    race(m.index, m[3], `\`${m[3]}\` is read from \`${m[2]}\`, changed here and written back later.`);
  }
  for (const m of each(new RegExp(String.raw`\b([\w$]+)\.(${COUNTER})\s*(?:[-+]=|=\s*\1\.\2\s*[-+]|--|\+\+)`, 'gi'))) {
    const f = s.outer(m.index);
    if (f.file || m[1] === 'this' || !fetched(text(f), m[1]) || !new RegExp(String.raw`\b${esc(m[1])}\.save\s*\(`).test(code.slice(m.index, f.close))) continue;
    race(m.index, m[2], `\`${m[1]}.${m[2]}\` is changed in memory and then saved.`);
  }
  for (const m of each(new RegExp(String.raw`\bSET\s+["\x60]?(${COUNTER})["\x60]?\s*=\s*(?:\$\d|\?|\$\{)`, 'gi'))) {
    const body = text(s.outer(m.index));
    if (new RegExp(String.raw`SELECT\b[^;\x60]{0,200}(?:\b${m[1]}\b|\*)`, 'i').test(body) && new RegExp(String.raw`\b${m[1]}\b\)?\s*[-+]\s*[\w$]`, 'i').test(body)) race(m.index, m[1], `\`${m[1]}\` is selected, changed in code and written back as a fixed value.`);
  }

  // ---------- state shared between users ----------
  for (const m of each(/^(?:let|var)\s+(currentUser\w*|current_user|user|userId|session|authUser|loggedInUser|activeUser|tenant|tenantId|orgId|userData)\s*(?::[^=;\n]{1,80})?(?:=\s*(?:null|undefined|''|""|\{\}))?\s*;?[ \t]*$/gm)) {
    const set = [...code.matchAll(new RegExp(String.raw`(?<![\w$.])(?<!(?:const|let|var)\s{1,4})${m[1]}\s*=(?!=|>)\s*([^;\n]{1,200})`, 'g'))]
      .find((x) => x.index > m.index + m[0].length && s.around(x.index).some(isHandler) && /\breq\b|\brequest\b|cookies|session|decoded|getUser|auth\s*\(|verify|payload|\bawait\b/i.test(x[1]) && !shadowed(code, s, x.index, m[1]));
    if (set) add('shared-request-state', set.index, `\`${m[1]}\` is declared outside the handler and set here for each request.`);
  }
  for (const m of each(/\b(?:app|server)\.locals\.(user\w*|currentUser|session|tenant\w*|auth\w*)\s*=(?!=)/g)) if (s.around(m.index).some(isHandler)) add('shared-request-state', m.index, `\`${m[0].replace(/\s*=$/, '')}\` belongs to the whole app, not to this request. \`res.locals\` is the one per request.`);

  // ---------- failures nobody sees ----------
  lostWrites();
  const WRITE = /\b(?:prisma|db|tx)\.\w+\.(?:create|update|upsert)(?:Many)?\s*\(|\bstripe\.\w+(?:\.\w+)?\.(?:create|update|cancel|capture)\s*\(|\.save\s*\(\s*\)|\.(?:insertOne|updateOne)\s*\(|\bINSERT\s+INTO\b|\bUPDATE\s+\w+\s+SET\b/;
  for (const m of each(/\}\s*catch\s*(?:\(\s*[\w$]*(?:\s*:\s*\w+)?\s*\)\s*)?\{\s*\}/g)) {
    const open = s.back.get(m.index);
    const body = open === undefined ? '' : code.slice(open, m.index);
    const w = body.match(WRITE);
    if (w && /\btry\s*$/.test(code.slice(Math.max(0, open - 20), open))) add('error-swallowed', m.index, `An empty catch hides a failed \`${w[0].replace(/\s*\($/, '').slice(0, 50)}\`.`);
  }
  for (const m of each(/process\.on\s*\(\s*['"]uncaughtException['"]\s*,/g)) {
    const args = s.args(code.indexOf('(', m.index));
    if (/=>|function/.test(args) && !/process\.exit|exit\s*\(|shutdown|close\s*\(|terminate|abort|throw|captureException|fatal/i.test(args)) add('crash-ignored', m.index, 'The `uncaughtException` handler logs and carries on.');
  }
  const braces = [...s.pair].filter(([a]) => code[a] === '{');
  if (/from\s+['"]next\/navigation['"]/.test(code) && braces.length < 5000) for (const m of each(/(?<![\w.])(redirect|permanentRedirect|notFound)\s*\(/g)) {
    // The innermost try around the call whose catch does not pass the error on.
    const around = braces.filter(([a, b]) => a < m.index && m.index < b).sort((x, y) => y[0] - x[0]);
    for (const [a, b] of around) {
      const lead = code.slice(Math.max(0, a - 12), a);
      if (/=>\s*$|\bfunction\b[^{};]*$/.test(code.slice(Math.max(0, a - 60), a))) break;
      if (!/\btry\s*$/.test(lead)) continue;
      const c = code.slice(b, b + 80).match(/^\}\s*catch\s*(?:\([^)]*\)\s*)?\{/);
      const inside = c ? code.slice(b, s.pair.get(b + c[0].length - 1) ?? b) : '';
      if (c && !/\bthrow\b|rethrow|isRedirectError|NEXT_REDIRECT/.test(inside)) once('redirect-in-try', m.index, `\`${m[1]}()\` inside a try whose catch keeps the error.`);
      break;
    }
  }

  // ---------- reads that write ----------
  if (/(?:^|\/)app\/.*route\.[cm]?[jt]s$/.test(path) || /\b(?:app|router)\.get\s*\(/.test(code)) {
    const PLANNED = /cron|webhook|callback|auth|oauth|verify|confirm|unsubscribe|track|click|redirect|visit|view|health|sync|invite|magic|logout|signout|token|open|pixel|badge|install|connect/i;
    const CHANGES = /\bawait\s+(?:(?:prisma|db)\.(\w+)\.(?:create|update|delete)(?:Many)?|\w*supabase\w*\s*\.from\(\s*['"](\w+)['"]\s*\)\s*\.(?:insert|update|delete)|stripe\.\w+\.(?:create|cancel))\s*\(/;
    const handlers = s.functions.filter((f) => f.name === 'GET' && /export\s/.test(f.lead)).map((f) => ({ ...f, where: path }));
    for (const m of each(/\b(?:app|router)\.get\s*\(\s*(['"`])([^'"`\n]{1,120})\1/g)) {
      const close = s.pair.get(code.indexOf('(', m.index));
      if (close !== undefined) handlers.push({ open: m.index, close, where: m[2] });
    }
    for (const h of handlers) {
      if (PLANNED.test(h.where) || h.close - h.open > MAX_BLOCK) continue;
      const w = code.slice(h.open, h.close).match(CHANGES);
      const target = w && (w[1] || w[2] || 'stripe');
      if (w && !PLANNED.test(target) && !/log|event|visit|view|session|analytic|stat|usage|cache|audit|last_?seen|metric|hit/i.test(target)) add('get-changes-data', h.open + w.index, `The GET handler runs \`${w[0].replace(/^await\s+/, '').replace(/\s*\($/, '').replace(/\s+/g, '').slice(0, 60)}\`.`);
    }
  }

  // ---------- several writes ----------
  const reported = new Set();
  for (const m of each(/\b(?:prisma|db|this\.prisma|ctx\.(?:prisma|db)|supabase\w*)\s*\.(?:(\w+)\.(?:create|update|delete|upsert)(?:Many)?|from\(\s*['"](\w+)['"]\s*\)\s*\.(?:insert|update|delete|upsert))\s*\(/g)) {
    const f = s.outer(m.index);
    if (f.file || reported.has(f.open)) continue;
    const body = text(f);
    if (/\$transaction|\.transaction\s*\(|\.rpc\s*\(|\bBEGIN\b/.test(body)) continue;
    const tables = new Set([...body.matchAll(/\bawait\s+(?:prisma|db|this\.prisma|ctx\.(?:prisma|db)|supabase\w*)\s*\.(?:(\w+)\.(?:create|update|delete|upsert)(?:Many)?|from\(\s*['"](\w+)['"]\s*\)\s*\.(?:insert|update|delete|upsert))\s*\(/g)].map((x) => x[1] || x[2]));
    if (tables.size > 1 && [...tables].some((t) => /order|payment|invoice|balance|wallet|credit|ledger|booking|reservation|stock|inventory|subscription|payout|transfer/i.test(t))) {
      reported.add(f.open);
      add('writes-not-atomic', m.index, `Writes to ${[...tables].slice(0, 4).map((t) => `\`${t}\``).join(', ')} one after the other.`);
    }
  }
  for (const m of each(/(?:\$transaction|\.transaction|withTransaction)\s*\(\s*(?:async\b)/g)) {
    const args = s.args(code.indexOf('(', m.index));
    const call = args.match(OUTSIDE);
    if (call) add('call-in-transaction', m.index, `\`${call[0].replace(/\s*\($/, '')}\` is called inside it.`);
  }

  // ---------- locks ----------
  for (const m of each(/\.set\s*\(/g)) {
    const args = s.args(m.index + m[0].length - 1);
    if (args.length > 400 || !/,\s*['"]NX['"]|\bNX\s*:\s*true|\bnx\s*:\s*true/.test(args) || !/lock|mutex|lease|running|busy|in_?progress/i.test(args + code.slice(Math.max(0, m.index - 300), m.index))) continue;
    if (!/['"](?:EX|PX|EXAT|PXAT)['"]|\b(?:EX|PX|ex|px|EXAT|PXAT|expiration)\s*:/.test(args)) add('lock-no-expiry', m.index, '`SET ... NX` without `EX` or `PX`.');
  }
  for (const m of each(/\.set(?:nx|NX)\s*\(/g)) if (!/\.p?expire\w*\s*\(/i.test(text(s.scope(m.index)))) add('lock-no-expiry', m.index, '`SETNX` cannot set an expiry, and none follows.');
  if (/['"]NX['"]|\bnx\s*:\s*true/i.test(code) && !/\.eval(?:sha)?\s*\(|defineCommand|redlock/i.test(code)) for (const m of each(/\.(?:del|delete|unlink)\s*\(\s*(?:['"`][^'"`\n]*lock[^'"`\n]*['"`]|[\w$.]*lock[\w$]*)\s*\)/gi)) once('lock-released-by-anyone', m.index, `\`${m[0].slice(1, 60)}\``);

  for (const m of each(/\b(?:redis|kv|cache|redisClient|client)\.set\s*\(\s*/g)) {
    const args = s.args(code.indexOf('(', m.index));
    if (!/redis|upstash|@vercel\/kv|ioredis/i.test(code) || !/^\s*(?:['"`][^'"`]*cache|\w*cache\w*)/i.test(args) || args.length > 1500) continue;
    if (!/['"](?:EX|PX|EXAT|PXAT|KEEPTTL)['"]|\b(?:ex|px|exat|EX|PX|ttl|expiration|keepTtl)\b\s*[:,}]/.test(args) && !/\.p?expire\w*\s*\(/i.test(text(s.scope(m.index)))) once('cache-never-expires', m.index, `\`${m[0].trim()}${args.slice(0, 40).replace(/\s+/g, ' ')}...)\` has no lifetime.`);
  }

  // ---------- retries ----------
  for (const m of each(/\b(for|while)\s*\(/g)) {
    const open = m.index + m[0].length - 1;
    const close = s.pair.get(open);
    if (close === undefined || close - open > 400) continue;
    const head = code.slice(open + 1, close);
    const b = close + 1 + code.slice(close + 1, close + 20).search(/\{/);
    const end = code[b] === '{' ? s.pair.get(b) : undefined;
    if (end === undefined || end - b > MAX_BLOCK) continue;
    const body = code.slice(b, end);
    const caught = body.search(/\}\s*catch\b/);
    if (caught < 0 || !/\bawait\b/.test(body)) continue;
    const counted = /retr|attempt|(?<!en)tries/i.test(head);
    const endless = /^\s*(?:true|1)\s*$|^\s*;\s*;\s*$/.test(head);
    if (!counted && !endless) continue;
    const pay = body.match(/\bstripe\.(?:paymentIntents|charges|transfers|payouts|refunds)\.create\s*\(/);
    if (pay && !/idempotency/i.test(body)) add('retry-charges-twice', b + pay.index, `\`${pay[0].replace(/\s*\($/, '')}\` inside a retry loop.`);
    if (WAITS.test(body)) continue;
    const net = /(?<![\w.])fetch\s*\(|axios|\.(?:request|send|post|get|create|connect)\s*\(/.test(body);
    if (!net) continue;
    if (endless) {
      const o = code.indexOf('{', b + caught);
      const catcher = code.slice(o, s.pair.get(o) ?? o);
      if (!/\b(?:throw|return|break)\b/.test(catcher) && !/\.(?:read|recv|receive|next|take)\s*\(/.test(body)) add('retry-forever', m.index, 'An endless loop swallows the error and tries again at once.');
    } else add('retry-no-backoff', m.index, 'The loop tries again right after a failure.');
  }
  for (const m of each(CHARGE)) {
    const args = s.args(m.index + m[0].length - 1);
    if (!/idempotency/i.test(args) && !/,\s*[\w$.]+\s*,?\s*$/.test(args.replace(/\{[\s\S]*\}/, '{}'))) once('payment-no-idempotency-key', m.index, `\`${m[0].replace(/\s*\($/, '')}\``);
  }

  // ---------- webhooks ----------
  const hook = code.match(/\bconstructEvent(?:Async)?\s*\(/);
  if (hook) {
    const effect = code.match(/\bincrement\s*:|\b\w*(?:credits|balance)\w*\s*:\s*[^,\n]*\+|\.(?:create|insert|insertOne)\s*\(|\bsend\w*Email\s*\(|\bsendMail\s*\(|resend\.emails\.send|\+\s*(?:\d+|amount|credits)\b/);
    const effectOutside = effect && !/stripe\w*\.[\w.]*$/.test(code.slice(Math.max(0, effect.index - 40), effect.index));
    if (effectOutside && !/\bevent\??\.id\b|event_?id|stripe_?event|upsert|onConflict|on\s+conflict|idempot|already|processed|\bdedup|isDuplicate|skipDuplicates|P2002|23505/i.test(code)) add('webhook-replay', hook.index, `The event id is never looked at, and \`${effect[0].replace(/\s+/g, ' ').replace(/\s*\($/, '').slice(0, 50)}\` runs on every delivery.`);
  }
  const mac = code.match(/\bcreateHmac\s*\(/);
  if (mac && /(?:\.get\s*\(|headers\s*\[|header\s*\()\s*['"](?:x-slack-request-timestamp|webhook-timestamp|x-[\w-]*timestamp)['"]/i.test(code) && !/Date\.now|new\s+Date\b|Math\.abs|dayjs|tolerance/.test(code)) add('webhook-no-replay-window', mac.index, 'The timestamp header is signed but never compared with the time now.');

  // ---------- queues ----------
  for (const m of each(/\.nack\s*\(/g)) {
    const args = s.args(m.index + m[0].length - 1).split(',').map((x) => x.trim());
    if ((args.length < 3 || args[2] === 'true') && !/x-death|dead.?letter|retry|retries|attempt/i.test(code)) once('queue-poison-loop', m.index, `\`nack(${args.join(', ').slice(0, 40)})\` puts the message straight back.`);
  }
  if (/from\s+['"]bullmq['"]|require\(\s*['"]bullmq['"]/.test(code)) for (const m of each(/new\s+Worker\s*(?:<[^>(]*>)?\s*\(/g)) if (!/\.on\s*\(\s*['"](?:failed|error)['"]|OnWorkerEvent|QueueEvents/.test(code)) once('queue-failures-unseen', m.index, '`new Worker` with no `failed` listener in this file.');

  // ---------- outside calls ----------
  const serverSide = /(?<![\w.])fetch\s*\(/.test(code) || /axios/.test(code);
  if (serverSide) {
    if (!/\btimeout\b|\bsignal\b|AbortSignal|AbortController/i.test(code)) {
      const m = [...each(/(?<![\w.$'"`/-])(?:fetch|axios(?:\.(?:get|post|put|patch|delete|request))?)\s*\(\s*(?=[^)\s])/g)].find((x) => !/^\s*['"`]\//.test(code.slice(x.index + x[0].length)) && !/function\s+$|\basync\s+$/.test(code.slice(Math.max(0, x.index - 12), x.index)));
      if (m) once('call-no-timeout', m.index, `\`${m[0].replace(/\s*\(\s*$/, '')}\` with no limit on how long it may take.`);
    }
  }
  for (const m of each(/\bPromise\.all(?:Settled)?\s*\(\s*([\w$.]+)\s*\.map\s*\(\s*async\b/g)) {
    const args = s.args(code.indexOf('(', m.index));
    const call = args.match(OUTSIDE);
    if (call && !/chunk|batch|slice|limit/i.test(m[1]) && !/p-?limit|limit\s*\(|\bchunk/i.test(code)) once('unbounded-fan-out', m.index, `One \`${call[0].replace(/\s*\($/, '')}\` for each item of \`${m[1]}\`, all at once.`);
  }

  // ---------- database use ----------
  const FIND = /\bawait\s+(?:(?:prisma|db|tx|this\.prisma|ctx\.(?:prisma|db))\s*\.\s*\w+\s*\.\s*(?:find\w*|count|aggregate)\s*\(|supabase\w*\s*\.from\s*\(|[A-Z]\w+\.(?:findOne|findById|findByPk|findAll|findFirst)\s*\(|(?:pool|client|db|connection|conn)\s*\.\s*query\s*\(\s*['"`]\s*SELECT)/;
  for (const m of each(/\bfor\s*(?:await\s*)?\(\s*(?:const|let|var)\s+([\w$]+|\{[^}]*\}|\[[^\]]*\])\s+of\s+([^{;]{1,120})\)\s*\{/g)) {
    const open = m.index + m[0].length - 1;
    const body = code.slice(open, Math.min(s.pair.get(open) ?? open, open + MAX_BLOCK));
    const q = body.match(FIND);
    if (q && !/batch|chunk|page/i.test(m[1] + m[2]) && !/^\s*\[/.test(m[2])) once('query-in-loop', open + q.index, `One query for each item of \`${m[2].trim().slice(0, 40)}\`.`);
  }
  for (const m of each(/([\w$.]+)\.(?:map|forEach)\s*\(\s*async\b/g)) {
    const args = s.args(code.indexOf('(', m.index + m[1].length));
    const q = args.match(FIND);
    if (q && !/batch|chunk|page/i.test(m[1])) once('query-in-loop', m.index, `One query for each item of \`${m[1]}\`.`);
  }
  for (const m of each(/\bnew\s+(PrismaClient|Pool|MongoClient)\s*\(|\b(mongoose\.connect|mysql\.createPool|createPool)\s*\(/g)) {
    const f = s.around(m.index);
    const near = f[f.length - 1];
    if (!near || !f.some(isHandler) || /if\s*\(\s*!|\?\?=|\|\|=|global|cached|isConnected|readyState/i.test(text(near))) continue;
    add('client-per-request', m.index, `\`${m[1] || m[2]}\` is created inside the handler.`);
  }
  for (const m of each(/\b(?:prisma|db|ctx\.(?:prisma|db)|this\.prisma)\.(\w+)\.findMany\s*\(\s*(?:\{\s*\})?\s*\)|\b([A-Z]\w+)\.(?:find|findAll)\s*\(\s*(?:\{\s*\})?\s*\)(?!\s*\.(?:limit|sort\([^)]*\)\s*\.limit|countDocuments|skip))/g)) if (s.around(m.index).some(isHandler) || /(?:^|\/)(?:api|routes?|controllers?)\//.test(path)) once('unbounded-query', m.index, `Every row of \`${m[1] || m[2]}\`.`);

  // ---------- memory ----------
  for (const m of each(/^(?:export\s+)?const\s+([\w$]*(?:cache|sessions?|store|buckets?|attempts|hits|requests|visitors|limits?|seen|pending|tracker|otps?|codes)[\w$]*)\s*(?::[^=\n]{1,120})?=\s*(?:new\s+(?:Map|Set)\b[^;\n]{0,120}\(\s*\)|\{\s*\})(?:\s*as\s[^;\n]*)?\s*;?[ \t]*$/gim)) {
    const n = esc(m[1]);
    const grows = [...code.matchAll(new RegExp(String.raw`\b${n}\s*(?:\.(?:set|add)\s*\(\s*(?!['"])|\[\s*(?!['"\d])[^\]\n]{1,80}\]\s*=(?!=))`, 'g'))].find((x) => s.around(x.index).length);
    const perVisitor = /attempts|hits|sessions?$|sessions|requests|visitors|buckets?|limits?|otps?|tracker/i.test(m[1]) || (grows && /user|\bip\b|email|token|query|\burl|session|\breq\b|search|phone/i.test(code.slice(grows.index, grows.index + 120)));
    if (grows && perVisitor && !new RegExp(String.raw`\b${n}\s*\.\s*(?:delete|clear|size)\b|delete\s+${n}\s*\[|\b${n}\s*=(?!=)[^;\n]*$|Object\.keys\(\s*${n}`).test(code.slice(m.index + m[0].length))) add('memory-grows', m.index, `\`${m[1]}\` gets a new entry at line ${1 + code.slice(0, grows.index).split('\n').length - 1} and never loses one.`);
  }
  if (/['"]express-session['"]/.test(code)) for (const m of each(/\b(?:session|expressSession)\s*\(\s*\{/g)) {
    const args = s.args(code.indexOf('(', m.index));
    if (!/\bstore\b|\.\.\./.test(args)) add('session-in-memory', m.index, '`session({ ... })` has no `store`.');
  }
  if (/text\/event-stream/.test(code)) {
    const m = code.match(/\bsetInterval\s*\(/) || code.match(/\b(?:emitter|events?|bus|pubsub|redis\w*|subscriber|sub)\.(?:on|subscribe)\s*\(/i);
    if (m && !/['"](?:close|abort|aborted|finish|end)['"]|\bcancel\s*[(:]|clearInterval|\.off\s*\(|removeListener|unsubscribe/.test(code)) add('stream-no-cleanup', m.index, `\`${m[0].replace(/\s*\($/, '')}\` in an event stream, and nothing reacts when the connection closes.`);
  }
  for (const m of each(/\b(?:req|request)\.on\s*\(\s*['"]data['"]\s*,/g)) {
    const args = s.args(code.indexOf('(', m.index));
    if (/\+=|\.push\s*\(|concat/.test(args) && !/length|destroy|limit|max|size/i.test(text(s.scope(m.index)).replace(/content-length/gi, ''))) add('body-no-limit', m.index, 'The parts of the body are collected without counting them.');
  }
  for (const m of each(/\blimit\s*:\s*['"](\d+)\s*(mb|gb)['"]/gi)) if ((/gb/i.test(m[2]) || Number(m[1]) >= 100) && /json|urlencoded|bodyParser|bodySizeLimit/.test(code.slice(Math.max(0, m.index - 120), m.index))) add('body-no-limit', m.index, `Bodies up to ${m[1]} ${m[2].toUpperCase()} are read into memory.`);

  // ---------- blocking ----------
  for (const m of each(/\b(execSync|execFileSync|spawnSync|pbkdf2Sync|scryptSync|hashSync|compareSync|gzipSync|brotliCompressSync)\s*\(/g)) if (s.around(m.index).some(isHandler)) once('event-loop-blocked', m.index, `\`${m[1]}\` in a request handler.`);
  for (const m of each(/\b(?:server|httpServer)\.(requestTimeout|headersTimeout|timeout)\s*=\s*0\b/g)) if (m[1] !== 'timeout') add('server-no-timeout', m.index, `\`${m[1]} = 0\` turns the limit off.`);

  // ---------- caching ----------
  const PERSONAL = /getServerSession|\bauth\s*\(\s*\)|\.getUser\s*\(|currentUser\s*\(|\breq\.user\b|\breq\.session\b|session\.user|getSession\s*\(|requireUser|requireAuth|locals\.user|\bcookies\s*\(\s*\)\s*\.get/;
  for (const m of each(/['"]cache-control['"]\s*[,:\]]\s*=?\s*['"`]([^'"`\n]*(?:\bpublic\b|s-maxage)[^'"`\n]*)['"`]/gi)) {
    const f = s.outer(m.index);
    if (!f.file && PERSONAL.test(text(f)) && !/private|no-store|max-age=0\s*$/.test(m[1]) && !/['"]vary['"][^\n]{0,40}(?:cookie|authorization)/i.test(text(f))) add('private-page-cached', m.index, `\`Cache-Control: ${m[1]}\` on an answer that depends on the signed-in user.`);
  }

  // ---------- sockets ----------
  const io = /['"]socket\.io['"]/.test(code);
  for (const m of each(/new\s+(?:WebSocketServer|WebSocket\.Server|ws\.Server|WSServer)\s*\(|new\s+(?:Server|SocketServer|SocketIOServer|IOServer)\s*(?:<[^>(]*>)?\s*\(/g)) {
    const isWs = /WebSocket|ws\.|WSS/.test(m[0]);
    if (!isWs && !io) continue;
    if (!/verifyClient|authenticat|\bauth\b|token|\bjwt\b|session|cookie|passport|getUser|authoriz|apikey|api_key|secret/i.test(code)) add('websocket-no-auth', m.index, 'Nothing in this file looks at who is connecting.');
    else if (isWs && /cookie|session/i.test(code) && !/origin/i.test(code) && !/token|bearer/i.test(code)) add('websocket-no-origin-check', m.index, 'Connections are recognised by cookie, and `Origin` is never read.');
    const args = s.args(m.index + m[0].length - 1);
    if (isWs && !/maxPayload/.test(code) && !/\.\.\./.test(args)) add('websocket-no-size-limit', m.index, 'No `maxPayload`.');
  }

  // ---------- endpoints and settings ----------
  if (/(?:^|\/)api\/(?:[\w[\]()-]+\/)*crons?(?:\/|\.|-)/i.test(path) && /export\s+(?:default|(?:async\s+)?function\s+(?:GET|POST)|const\s+(?:GET|POST))/.test(code) && !/CRON_SECRET|authorization|signature|qstash|secret|x-cron|\bauth\w*\s*\(|getSession|token|api[-_]?key|verif/i.test(code) && !/export\s+(?:const\s+(?:GET|POST)\s*=|default)\s*(?:\w+\(|\w+\s*;?\s*$)|export\s*\{/m.test(code)) {
    add('cron-endpoint-open', Math.max(0, code.search(/export\s/)), 'The route runs for anyone who opens its address.');
  }
  for (const m of each(/\b(?:twilio\w*|client|twilioClient)\.(?:messages|verify\.v2[\s\S]{0,60}?\.verifications)\.create\s*\(/g)) if (/twilio/i.test(code) && s.around(m.index).some(isHandler) && !RATE.test(code)) once('sms-no-rate-limit', m.index, 'A request handler sends a text message, and nothing here limits how often.');
  for (const m of each(/process\.env\.(\w*(?:(?:DISABLE|SKIP|BYPASS)_?\w*(?:AUTH(?!OR_|ORS)|2FA|MFA|PERMISSION|SIGNATURE|VERIF)|(?:SKIP|BYPASS)_?LOGIN)\w*)/g)) {
    const around = code.slice(Math.max(0, m.index - 200), m.index + 200);
    if (!/NODE_ENV|isDev|isProd|development|production/i.test(around) && !/ENV_VALID|MINIF|OAUTH_STATE_HELP/.test(m[1])) once('auth-bypass-switch', m.index, `\`${m[1]}\``);
  }
  for (const m of each(/\.set\s*\(\s*['"]trust proxy['"]\s*,\s*true\s*\)|\btrustProxy\s*:\s*true\b/g)) add('proxy-trusted-blindly', m.index, `\`${m[0].replace(/^\./, '')}\``);
  for (const m of each(/\b(?:credentials|ServerCredentials|ChannelCredentials)\.createInsecure\s*\(/g)) {
    const near = code.slice(Math.max(0, m.index - 300), m.index);
    if (!/localhost|127\.0\.0\.1|unix:/.test(near)) once('grpc-no-tls', m.index, `\`${m[0].replace(/\s*\($/, '')}\``, /Server/.test(m[0]) ? 'low' : undefined);
  }
  for (const m of each(/\bsynchronize\s*:\s*true\b/g)) if (/typeorm|DataSource|TypeOrmModule/i.test(code)) add('schema-auto-sync', m.index, '`synchronize: true` in the TypeORM settings.');
  for (const m of each(/\.sync\s*\(\s*\{[^}]{0,120}\b(force|alter)\s*:\s*true/g)) add('schema-auto-sync', m.index, `\`sync({ ${m[1]}: true })\`${m[1] === 'force' ? ' drops every table first' : ''}.`, m[1] === 'force' ? 'high' : 'medium');
  if (/['"]jsonwebtoken['"]/.test(code)) for (const m of each(/\b(?:jwt|jsonwebtoken)\.verify\s*\(/g)) if (!/algorithms/.test(s.args(m.index + m[0].length - 1)) && !/,\s*(?:options|opts|\w+Options)\b/.test(s.args(m.index + m[0].length - 1))) once('jwt-algorithm-not-pinned', m.index, '`jwt.verify` without `algorithms`.');
  for (const m of each(/\bclockTolerance\s*:\s*(\d[\d_]*|['"]\d+\s*(?:m|min|minutes?|h|hours?|d|days?)['"])/g)) if (Number(m[1].replace(/_/g, '')) > 300 || /h|d/.test(m[1]) || Number((m[1].match(/^['"](\d+)\s*m/) || [])[1]) > 5) add('clock-tolerance-wide', m.index, `\`${m[0]}\``);
  oauth(path, code, false, add);
}

const esc = (x) => x.replace(/[$.*+?^{}()|[\]\\]/g, '\\$&');

/** Is this name filled from an awaited read in the function? */
function fetched(body, name) {
  const n = esc(name);
  return new RegExp(String.raw`\b(?:const|let|var)\s+(?:${n}\b|\[[^\]]{0,120}\b${n}\b|\{[^}]{0,200}\b${n}\b)[^=]{0,80}=\s*(?:\(\s*)?await\b|\b${n}\s*=\s*\(?\s*await\b`).test(body);
}

function shadowed(code, s, index, name) {
  return s.around(index).some((f) => new RegExp(String.raw`\b(?:const|let|var)\s+(?:\{[^}]{0,200}\b)?${name}\b`).test(code.slice(f.open, f.close)) || new RegExp(String.raw`\b${name}\b`).test(f.params || ''));
}

function oauth(path, code, client, add) {
  // The address the user is sent to: response_type=code, or the same as an object.
  const m = code.match(/response_type=code\b|['"]?response_type['"]?\s*[:,]\s*['"]code['"]/);
  if (!m) return;
  const near = code.slice(Math.max(0, m.index - 1500), m.index + 1500);
  if (!/client_id/.test(near) || /oauth2?[-_]?(?:server|provider)|authorization[-_]server|registered/i.test(path)) return;
  if (!/\bstate\b/i.test(near)) add('oauth-no-state', m.index, 'The sign-in address has no `state`.');
  else if (client && !/code_challenge/.test(near)) add('oauth-no-pkce', m.index, 'The sign-in address has no `code_challenge`.');
}

// ---------- Python ----------
function auditPython(path, code, add) {
  const lines = code.split('\n');
  const at = [];
  for (let i = 0, o = 0; i < lines.length; i++) { at.push(o); o += lines[i].length + 1; }
  const indent = (l) => l.match(/^[ \t]*/)[0].length;
  const blockEnd = (i) => {
    const base = indent(lines[i]);
    let j = i + 1;
    // A header can run over several lines until its colon.
    while (j < lines.length && !/:\s*$/.test(lines[j - 1]) && j - i < 30) j++;
    while (j < lines.length && (!lines[j].trim() || indent(lines[j]) > base)) j++;
    return j;
  };
  const defs = [];
  lines.forEach((l, i) => {
    const m = l.match(/^[ \t]*(async\s+)?def\s+(\w+)\s*\(/);
    if (!m) return;
    const end = blockEnd(i);
    let top = i;
    while (top > 0 && (/^\s*@/.test(lines[top - 1]) || /^\s*[)\w"'].*[,)]\s*$/.test(lines[top - 1]) && indent(lines[top - 1]) >= indent(l) && lines.slice(Math.max(0, top - 8), top).some((x) => /^\s*@/.test(x)))) top--;
    defs.push({ from: i, to: end, async: !!m[1], name: m[2], body: lines.slice(i, end).join('\n'), decorators: lines.slice(top, i).join('\n') });
  });
  const once = new Set();
  const first = (check, line, detail, severity) => { if (!once.has(check)) { once.add(check); add(check, at[line], detail, severity); } };
  const args = (i, col) => {
    let depth = 0;
    let out = '';
    for (let j = i; j < Math.min(lines.length, i + 40); j++) {
      for (let k = j === i ? col : 0; k < lines[j].length; k++) {
        const c = lines[j][k];
        if ('([{'.includes(c)) depth++;
        else if (')]}'.includes(c) && --depth === 0) return out;
        out += c;
      }
      out += '\n';
    }
    return out;
  };

  lines.forEach((l, i) => {
    let m = l.match(/\brequests\.(get|post|put|patch|delete|head|request)\s*\(/) || l.match(/\burlopen\s*\(/);
    if (m && !/\btimeout\s*=|\*\*/.test(args(i, m.index + m[0].length - 1))) first('call-no-timeout', i, `\`${m[0].replace(/\s*\($/, '')}\` waits for ever by default.`);
    if ((m = l.match(/\bhttpx\.\w+\s*\([^)]*timeout\s*=\s*None/))) first('call-no-timeout', i, '`timeout=None` turns the limit off.');
    if ((m = l.match(/\bstripe\.(PaymentIntent|Charge|Transfer|Refund|Payout)\.create\s*\(/)) && !/idempotency_key/.test(args(i, m.index + m[0].length - 1))) first('payment-no-idempotency-key', i, `\`stripe.${m[1]}.create\``);
    if ((m = l.match(/\.set\s*\(/)) && /\bnx\s*=\s*True/.test(args(i, m.index + 4)) && !/\b(?:ex|px|exat|pxat)\s*=/.test(args(i, m.index + 4))) add('lock-no-expiry', at[i], '`nx=True` without `ex` or `px`.');
    if (/\bgrpc\.(?:aio\.)?insecure_channel\s*\(/.test(l) && !/localhost|127\.0\.0\.1|unix:/.test(l)) first('grpc-no-tls', i, '`grpc.insecure_channel`');
    if (/^\s*forwarded_allow_ips\s*=\s*["']\*["']/.test(l)) add('proxy-trusted-blindly', at[i], '`forwarded_allow_ips = "*"`', 'low');
    if ((m = l.match(/(?:os\.environ(?:\.get)?|os\.getenv)\s*[[(]\s*["'](\w*(?:(?:DISABLE|SKIP|BYPASS)_?\w*(?:AUTH(?!OR_|ORS)|2FA|MFA|PERMISSION|SIGNATURE|VERIF)|(?:SKIP|BYPASS)_?LOGIN)\w*)["']/)) && !/DEBUG|development|production/i.test(lines.slice(Math.max(0, i - 3), i + 4).join('\n'))) first('auth-bypass-switch', i, `\`${m[1]}\``);
    if ((m = l.match(/\bleeway\s*=\s*(?:(\d+)\b|(?:datetime\.)?timedelta\(\s*(hours|days|minutes)\s*=\s*(\d+))/)) && (Number(m[1]) > 300 || /hours|days/.test(m[2] || '') || Number(m[3]) > 5)) add('clock-tolerance-wide', at[i], `\`${m[0]}\``);
    if (/@\w*(?:lru_cache)\s*\(\s*maxsize\s*=\s*None/.test(l) || /^\s*@(?:functools\.)?cache\s*$/.test(l)) {
      const d = defs.find((x) => x.from > i && x.from <= i + 3);
      if (d && /\(\s*(?!self\s*\)|cls\s*\)|\))\w/.test(lines[d.from]) && /user|request|token|query|email|key|ip|url|text/i.test(lines[d.from])) add('memory-grows', at[i], `\`${d.name}\` keeps every result it ever returned.`);
    }
    if (/^\s*for\s+\w+(?:\s*,\s*\w+)*\s+in\s+/.test(l) && !/batch|chunk|page|range\s*\(/i.test(l)) {
      const body = lines.slice(i + 1, blockEnd(i)).join('\n');
      const q = body.match(/\b[A-Z]\w+\.objects\.(?:get|filter|exclude|count|first)\s*\(|\b(?:db\.)?session\.(?:query|get|execute|scalar|scalars|exec)\s*\(/);
      if (q) first('query-in-loop', i, `\`${q[0].replace(/\s*\($/, '')}\` runs once for each item.`);
    }
    if (/^\s*(?:async\s+)?with\s+(?:transaction\.atomic|[\w.]*session\.begin|[\w.]*\.transaction)\s*\(/.test(l)) {
      const body = lines.slice(i + 1, blockEnd(i)).join('\n');
      const c = body.match(/\brequests\.(?:get|post|put|patch|delete)\s*\(|\bhttpx\.\w+\s*\(|\bstripe\.[A-Z]\w+\.\w+\s*\(|\bsend_mail\s*\(/);
      if (c) add('call-in-transaction', at[i], `\`${c[0].replace(/\s*\($/, '')}\` is called inside it.`);
    }
    if (/^\s*asyncio\.(?:create_task|ensure_future)\s*\(/.test(l) && !/add_done_callback/.test(lines.slice(i, i + 6).join('\n'))) first('task-may-vanish', i, 'The task is started and not kept anywhere.');
    if ((m = l.match(/^(\s*)except\b[^:]*:\s*(pass)?\s*$/)) && (m[2] || /^\s*pass\s*$/.test(lines[i + 1] || ''))) {
      let top = i - 1;
      while (top > 0 && i - top < 60 && !(lines[top].startsWith(`${m[1]}try:`) && indent(lines[top]) === m[1].length)) top--;
      const w = lines.slice(top, i).join('\n').match(/\.save\s*\(|\.commit\s*\(|\bstripe\.[A-Z]\w+\.\w+\s*\(|\.objects\.create\s*\(|\bINSERT\s+INTO\b/);
      if (w) add('error-swallowed', at[i], `\`except ... pass\` hides a failed \`${w[0].replace(/\s*\($/, '')}\`.`);
    }
    if (/^\s*while\s+(?:True|1)\s*:/.test(l)) {
      const body = lines.slice(i + 1, blockEnd(i)).join('\n');
      const c = body.match(/\bexcept\b[^\n]*:[ \t]*([^\n]*)\n?((?:[ \t]+[^\n]*\n?){0,4})/);
      if (c && /requests\.|httpx\.|urlopen|\.(?:get|post)\s*\(\s*["']http/.test(body) && !/sleep|wait|backoff/i.test(body) && !/\b(?:raise|return|break)\b/.test(c[1] + c[2])) add('retry-forever', at[i], 'An endless loop swallows the error and tries again at once.');
    }
  });

  for (const d of defs) {
    const line = (re) => d.from + Math.max(0, d.body.slice(0, Math.max(0, d.body.search(re))).split('\n').length - 1);
    if (!LOCKED.test(d.body)) {
      const m = d.body.match(new RegExp(String.raw`\b([a-z]\w*)\.(${COUNTER})\s*(?:[-+]=|=\s*\1\.\2\s*[-+])\s*[^\n]*`, 'i'));
      if (m && m[1] !== 'self' && /^[a-z]/.test(m[1]) && new RegExp(String.raw`\b${m[1]}\s*=[^=\n]*(?:\.get\s*\(|\.first\s*\(|\.one|get_object_or_404|scalar|objects|query|await|\.exec)`).test(d.body)) {
        const rest = d.body.slice(m.index);
        if (new RegExp(String.raw`\b${m[1]}\.save\s*\(|\.commit\s*\(`).test(rest)) add('lost-update', at[d.from + d.body.slice(0, m.index).split('\n').length - 1], `\`${m[1]}.${m[2]}\` is changed in memory and then saved.`, MONEY.test(m[2]) ? 'high' : 'medium');
      }
    }
    if (d.async) {
      const b = d.body.match(/(?<![\w.])(?:time\.sleep|requests\.(?:get|post|put|patch|delete))\s*\(/);
      const inner = b && defs.some((x) => x !== d && x.from > d.from && x.to <= d.to && !x.async && x.body.includes(b[0]));
      if (b && !inner) add('event-loop-blocked', at[line(/(?<![\w.])(?:time\.sleep|requests\.(?:get|post|put|patch|delete))\s*\(/)], `\`${b[0].replace(/\s*\($/, '')}\` inside \`async def ${d.name}\`.`, 'medium');
    }
    if (/@\w+\.websocket\s*\(/.test(d.decorators) && !/auth|token|cookie|session|origin|current_user|jwt|user_id|api_key/i.test(d.body.replace(/websocket\.session/g, '')) && !/Depends|Security/.test(d.body)) add('websocket-no-auth', at[d.from], `\`${d.name}\` accepts everyone who connects.`);
    if (/@\w*cache\w*\.(?:cached|memoize)\s*\(|@cached\s*\(/.test(d.decorators) && /current_user|\bsession\[|request\.user|\bg\.user/.test(d.body) && !/key_prefix\s*=\s*(?!["'])|make_cache_key|unless|key_builder|key\s*=/.test(d.decorators)) add('private-page-cached', at[d.from], `\`${d.name}\` is cached with one key for all users, but its answer depends on the user.`);
    const g = d.body.match(/^[ \t]*global\s+(current_user|user|user_id|session|logged_in_user|tenant\w*)\b/m);
    if (g && (/@\w+\.(?:route|get|post|put|patch|delete)\s*\(/.test(d.decorators) || /\brequest\b/.test(d.body))) add('shared-request-state', at[line(/global\s/)], `\`global ${g[1]}\` is set for each request.`);
  }
  if (/@\w*(?:task|shared_task)\s*\([^)]*max_retries\s*=\s*None/.test(code)) add('queue-poison-loop', code.search(/max_retries\s*=\s*None/), '`max_retries=None` tries for ever.');
  if (/createHmac|hmac\.new/.test(code) && /x-slack-request-timestamp|webhook-timestamp/i.test(code) && !/time\.time|datetime|\babs\s*\(/.test(code)) add('webhook-no-replay-window', code.search(/hmac\.new/), 'The timestamp header is signed but never compared with the time now.');
}

// ---------- Go and PHP ----------
function auditGo(code, add) {
  const m = code.match(/\bhttp\.(?:Get|Post|PostForm|Head)\s*\(|\bhttp\.DefaultClient\b|&?http\.Client\s*\{\s*\}/);
  if (m) add('call-no-timeout', m.index, `\`${m[0].replace(/\s*\($/, '')}\` waits for ever by default.`);
  const l = code.match(/\bhttp\.ListenAndServe(?:TLS)?\s*\(/);
  if (l) add('server-no-timeout', l.index, `\`${l[0].replace(/\s*\($/, '')}\` has no timeouts.`);
  const p = code.match(/_\s+"net\/http\/pprof"/);
  if (p && /http\.ListenAndServe(?:TLS)?\s*\([^,]*,\s*nil\s*\)/.test(code) && !/http\.ListenAndServe(?:TLS)?\s*\(\s*"(?:localhost|127\.0\.0\.1)/.test(code)) add('internals-exposed', p.index, 'Importing `net/http/pprof` adds `/debug/pprof` to the server that this file starts.', 'medium');
  const g = code.match(/\bgrpc\.WithInsecure\s*\(|\binsecure\.NewCredentials\s*\(/);
  if (g && !/localhost|127\.0\.0\.1|unix:/.test(code.slice(Math.max(0, g.index - 400), g.index + 200))) add('grpc-no-tls', g.index, `\`${g[0].replace(/\s*\($/, '')}\``);
}

function auditPhp(code, add) {
  const m = code.match(/\bcurl_init\s*\(/);
  if (m && !/CURLOPT_(?:CONNECT)?TIMEOUT/.test(code)) add('call-no-timeout', m.index, '`curl_init` without `CURLOPT_TIMEOUT`.');
}

// ---------- settings ----------
const PUSH = /\b(prisma\s+db\s+push|prisma\s+migrate\s+reset|drizzle-kit\s+push|sequelize\s+db:drop|typeorm\s+schema:(?:sync|drop))\b([^&|;\n"']*)/;
const pushes = (line) => {
  const m = line.match(PUSH);
  return m && { what: m[0].trim(), loses: /accept-data-loss|--force\b|reset|drop/.test(m[0]) };
};

const DEV_SERVER = /(?:^|[\s"'[,&;(])(next\s+dev|vite(?=\s*(?:$|["',\]]|--(?:host|port)))|nuxt\s+dev|astro\s+dev|remix\s+vite:dev|nodemon|ts-node-dev|tsx\s+watch|react-scripts\s+start|ng\s+serve|flask\s+run|manage\.py["',\s]+runserver|uvicorn[^&|;]*--reload|(?:npm|yarn|pnpm|bun)(?:["',\s]+run)?["',\s]+dev)(?=$|[\s"',\]])/;

/** True when the file is a settings file and there is nothing more to read in it. */
function auditSettings(path, lang, source, add) {
  const base = path.split('/').pop();
  const push = (hit, index, where) => add('schema-push-on-deploy', index, `${where} runs \`${hit.what}\`${hit.loses ? ', which may delete data without asking' : ''}.`, hit.loses ? 'high' : undefined);
  if (base === 'package.json') {
    for (const m of source.matchAll(/"(build|start|deploy|release|postinstall|vercel-build|heroku-postbuild|railway\w*|start:prod\w*|build:prod\w*|deploy:\w+|prestart|predeploy)"\s*:\s*"((?:[^"\\]|\\.){0,1000})"/g)) {
      const hit = pushes(m[2]);
      if (hit) push(hit, m.index, `The \`${m[1]}\` script`);
    }
    // `start` is what a host runs. Create React App and Angular name their dev server that way, and are hosted as files.
    const start = source.match(/"start(?::prod\w*)?"\s*:\s*"((?:[^"\\]|\\.){0,400})"/);
    const dev = start && start[1].match(DEV_SERVER);
    if (dev && !/react-scripts|ng\s+serve/.test(dev[1]) && /"(?:build|dev)"\s*:/.test(source) && !/"private-template"|"expo"/.test(source)) add('dev-server-in-production', start.index, `The \`start\` script runs \`${dev[1]}\`.`);
    return true;
  }
  if ((lang === 'docker' || /^(?:Procfile|fly\.toml|render\.ya?ml|vercel\.json|railway\.(?:json|toml))$/.test(base) || /(?:entrypoint|start|deploy|release)[\w.-]*\.sh$/.test(base)) && !/(?:^|[./-])(?:dev|local|test)/i.test(path)) {
    let o = 0;
    for (const l of source.split('\n')) {
      const hit = !/^\s*(?:#|\/\/)/.test(l) && pushes(l);
      if (hit) push(hit, o, 'The deploy');
      const dev = /^\s*(?:CMD|ENTRYPOINT|web:)/.test(l) && l.match(DEV_SERVER);
      if (dev) add('dev-server-in-production', o, `\`${l.trim().slice(0, 80)}\``);
      o += l.length + 1;
    }
    return lang !== 'json' && lang !== 'yaml';
  }
  if (/^application(?:-(?!dev|local|test)\w+)?\.(?:properties|ya?ml)$/.test(base) && !/(?:^|\/)test\//.test(path)) {
    const a = source.match(/^[ \t]*management\.endpoints\.web\.exposure\.include\s*[=:]\s*["']?\*|\bexposure:\s*\n\s*include:\s*["']?\*/m);
    if (a) add('internals-exposed', a.index, 'Spring Actuator shows every page (`include: *`), `env` and `heapdump` among them.');
    const d = source.match(/ddl-auto\s*[=:]\s*["']?(update|create-drop|create)\b/);
    if (d) add('schema-auto-sync', d.index, `\`ddl-auto: ${d[1]}\`${/create/.test(d[1]) ? ' drops and creates the tables at every start' : ''}.`, /create/.test(d[1]) ? 'high' : 'medium');
    return true;
  }
  return !(JS.has(lang) || ['py', 'go', 'php'].includes(lang));
}
