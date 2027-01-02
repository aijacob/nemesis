import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { scanRepo } from '../src/scan/engine.js';
import { loadConfig } from '../src/config.js';
import { auditBoundary } from '../src/audit/boundary.js';
import { RULES } from '../src/scan/rules/index.js';
import { isOperational } from '../src/llm/prompts.js';
import { tmpdir } from './helpers/util.js';

// Patterns from an outside audit of a production support desk: each flawed version must be found, each fixed one must not.
const IDS = /^NMS-(?:WEB-08[1-7]|IAC-060)$/;
const found = async (files) => {
  const dir = tmpdir();
  for (const [p, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, p)), { recursive: true });
    fs.writeFileSync(path.join(dir, p), text);
  }
  const { findings } = await scanRepo(dir, loadConfig(dir, {}));
  fs.rmSync(dir, { recursive: true, force: true });
  return findings.filter((f) => IDS.test(f.ruleId)).map((f) => `${f.ruleId}@${f.file}`).sort();
};

const CASES = {
  'NMS-WEB-081': { // secret follows address
    bad: {
      'server/smtp.go': 'package s\nconst masked = "••••••••"\nfunc save(in SMTP) error {\n\tif in.Password == masked {\n\t\tin.Password = s.cur.Password\n\t}\n\treturn store(in.Host, in.Password)\n}\n',
      'api/ai.ts': "export async function save(body: Settings) {\n  const saved = await db.settings.findFirst();\n  const apiKey = body.apiKey === '********' ? saved.apiKey : body.apiKey;\n  await db.settings.update({ data: { baseUrl: body.baseUrl, apiKey } });\n}\n",
      'api/mail.py': "def save(data):\n    current = Settings.load()\n    if data['smtp_password'] == MASK:\n        data['smtp_password'] = current.smtp_password\n    Settings.store(data['smtp_host'], data['smtp_password'])\n",
    },
    good: {
      'server/smtp.go': 'package s\nconst masked = "••••••••"\nfunc save(in SMTP) error {\n\tif in.Password == masked {\n\t\tif in.Host != s.cur.Host {\n\t\t\treturn errors.New("type the password again")\n\t\t}\n\t\tin.Password = s.cur.Password\n\t}\n\treturn store(in.Host, in.Password)\n}\n',
      'web/form.tsx': "export const Key = ({ c }) => <div>{c.secret === MASK ? 'Stored' : c.secret}<input name=\"url\" /></div>;\n",
      'api/profile.ts': "export function save(body) {\n  const pin = body.pin === '****' ? saved.pin : body.pin;\n  return db.profile.update({ data: { pin } });\n}\n",
    },
  },
  'NMS-WEB-082': { // open first setup
    bad: {
      'server/setup.go': 'package s\nfunc Setup(name, pw string) error {\n\tvar n int\n\tdb.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)\n\tif n > 0 {\n\t\treturn ErrDone\n\t}\n\treturn createUser(User{Name: name, Role: "admin"}, pw)\n}\n',
      'api/auth/register.ts': "export async function POST(req) {\n  const count = await prisma.user.count();\n  const role = count === 0 ? 'ADMIN' : 'USER';\n  return Response.json(await prisma.user.create({ data: { ...(await body(req)), role } }));\n}\n",
      'app/install.py': "def setup(request):\n    if User.objects.exists():\n        raise Http404\n    User.objects.create_user(request.POST['name'], password=request.POST['pw'], is_superuser=True)\n",
    },
    good: {
      'server/setup.go': 'package s\nfunc Setup(code, name, pw string) error {\n\tif subtle.ConstantTimeCompare([]byte(code), setupToken) != 1 {\n\t\treturn ErrCode\n\t}\n\tvar n int\n\tdb.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)\n\tif n > 0 {\n\t\treturn ErrDone\n\t}\n\treturn createUser(User{Name: name, Role: "admin"}, pw)\n}\n',
      'api/register.ts': "export async function POST(req) {\n  const count = await prisma.user.count();\n  if (count > 1000) return full();\n  return Response.json(await prisma.user.create({ data: { ...(await body(req)), role: 'member' } }));\n}\n",
      'api/stats.ts': "// shown after setup\nexport const stats = async () => ({ users: await prisma.user.count(), admins: await prisma.user.count({ where: { role: 'admin' } }) });\n",
    },
  },
  'NMS-WEB-083': { // two factor replaced early
    bad: {
      'server/totp.go': 'package s\nfunc begin(id int, secret string) {\n\tdb.Exec(`UPDATE users SET totp_secret = ?, totp_enabled = 0, totp_last_step = 0 WHERE id = ?`, secret, id)\n}\n',
      'api/mfa.ts': 'export const begin = (id, secret) =>\n  prisma.user.update({ where: { id }, data: { twoFactorSecret: secret, twoFactorEnabled: false } });\n',
    },
    good: {
      'server/totp.go': "package s\nfunc begin(id int, secret string) {\n\tdb.Exec(`UPDATE users SET totp_pending = ? WHERE id = ?`, secret, id)\n}\nfunc off(id int) {\n\tdb.Exec(`UPDATE users SET totp_enabled = 0, totp_secret = '' WHERE id = ?`, id)\n}\n",
      'api/mfa.ts': 'export const off = (id) =>\n  prisma.user.update({ where: { id }, data: { twoFactorSecret: null, twoFactorEnabled: false } });\nexport async function begin(user, secret) {\n  if (user.twoFactorEnabled) throw new Error("turn it off first");\n  await prisma.user.update({ where: { id: user.id }, data: { twoFactorSecret: secret, twoFactorEnabled: false } });\n}\n',
    },
  },
  'NMS-WEB-084': { // private peer is proxy
    bad: {
      'server/ip.go': 'package s\nfunc clientIP(r *http.Request) string {\n\tpeer, _ := netip.ParseAddrPort(r.RemoteAddr)\n\tif peer.Addr().IsLoopback() || peer.Addr().IsPrivate() {\n\t\treturn lastHop(r.Header.Get("X-Forwarded-For"))\n\t}\n\treturn peer.Addr().String()\n}\n',
      'app/ip.py': "def client_ip(request):\n    peer = ipaddress.ip_address(request.client.host)\n    if peer.is_private:\n        return request.headers['X-Forwarded-For'].rsplit(',', 1)[-1]\n    return str(peer)\n",
    },
    good: {
      'server/ip.go': 'package s\nfunc clientIP(r *http.Request) string {\n\tpeer, _ := netip.ParseAddrPort(r.RemoteAddr)\n\tif cfg.TrustedProxies.Contains(peer.Addr()) {\n\t\treturn lastHop(r.Header.Get("X-Forwarded-For"))\n\t}\n\treturn peer.Addr().String()\n}\n',
      'server/fetch.go': 'package s\n// Refuses to fetch private addresses.\nfunc allowed(a netip.Addr) bool { return !a.IsPrivate() && !a.IsLoopback() }\n',
    },
  },
  'NMS-WEB-085': { // inbound email unverified
    bad: {
      'server/inbound.go': 'package s\nimport "github.com/emersion/go-message/mail"\nfunc ingest(h mail.Header) {\n\tfroms, _ := h.AddressList("From")\n\tc, _ := ResolveContact(ctx, "email", froms[0].Address)\n\taddMessage(c)\n}\n',
      'jobs/mail.ts': "import { simpleParser } from 'mailparser';\nexport async function ingest(raw) {\n  const mail = await simpleParser(raw);\n  const customer = await findCustomer(mail.from.value[0].address);\n  await addMessage(customer, mail.text);\n}\n",
    },
    good: {
      'server/inbound.go': 'package s\nimport "github.com/emersion/go-message/mail"\nfunc ingest(h mail.Header) {\n\tfroms, _ := h.AddressList("From")\n\tc, _ := ResolveContact(ctx, "email", froms[0].Address, senderPassed(h))\n\taddMessage(c)\n}\n',
      'server/sender.go': 'package s\nfunc senderPassed(h mail.Header) bool { return passed(h.Values("Authentication-Results")) }\n',
      'jobs/send.ts': "import nodemailer from 'nodemailer';\nexport const send = async (mail) => { mail.from = 'support@example.com'; await findCustomer(mail.to); };\n",
    },
  },
  'NMS-WEB-086': { // api key never ends
    bad: { 'db/schema.sql': 'CREATE TABLE api_keys (\n  id INTEGER PRIMARY KEY,\n  name TEXT NOT NULL,\n  key_hash TEXT NOT NULL,\n  last_used_at INTEGER\n);\n' },
    good: {
      'db/001.sql': 'CREATE TABLE api_keys (\n  id INTEGER PRIMARY KEY,\n  key_hash TEXT NOT NULL,\n  last_used_at INTEGER\n);\n',
      'db/002.sql': 'ALTER TABLE api_keys ADD COLUMN expires_at INTEGER;\n',
      'db/other.sql': 'CREATE TABLE provider_api_keys (id INTEGER, provider TEXT, encrypted_key TEXT);\n',
    },
  },
  'NMS-WEB-087': { // webhook answered first
    bad: {
      'server/webhook.go': 'package s\nfunc webhook(w http.ResponseWriter, r *http.Request) {\n\tbody, _ := io.ReadAll(r.Body)\n\tif !validSignature(r, body) {\n\t\tw.WriteHeader(http.StatusForbidden)\n\t\treturn\n\t}\n\tw.WriteHeader(http.StatusOK)\n\tif err := app.ReceiveMessage(r.Context(), body); err != nil {\n\t\tlog.Println(err)\n\t}\n}\n',
      'api/webhook.js': "app.post('/webhook', async (req, res) => {\n  res.sendStatus(200);\n  const event = JSON.parse(req.body);\n  await db.orders.update({ where: { id: event.order }, data: { paid: true } });\n});\n",
    },
    good: {
      'server/webhook.go': 'package s\nfunc webhook(w http.ResponseWriter, r *http.Request) {\n\tbody, _ := io.ReadAll(r.Body)\n\tif r.Method == "HEAD" {\n\t\tw.WriteHeader(http.StatusOK)\n\t\treturn\n\t}\n\tif _, err := db.ExecContext(r.Context(), `INSERT INTO events (body) VALUES (?)`, body); err != nil {\n\t\tw.WriteHeader(http.StatusInternalServerError)\n\t\treturn\n\t}\n\tw.WriteHeader(http.StatusOK)\n\tapp.ReceiveMessage(r.Context(), body)\n}\n',
      'api/webhook.js': "app.post('/webhook', async (req, res) => {\n  await db.events.create({ data: { body: req.body } });\n  res.sendStatus(200);\n  await work();\n});\n",
      'api/orders.js': "// The webhook is in another file.\napp.get('/orders', async (req, res) => {\n  res.json({ ok: true });\n  await db.visits.create({ data: {} });\n});\n",
    },
  },
  'NMS-IAC-060': { // base image ended
    bad: { Dockerfile: 'FROM node:16-alpine AS build\nRUN npm ci\nFROM alpine:3.12\nUSER app\nCOPY --from=build /app /app\n', 'docker-compose.yml': 'services:\n  db:\n    image: postgres:9.6\n' },
    good: { Dockerfile: 'ARG V=3\nFROM scratch\nFROM alpine\nFROM node:${V}\nFROM node:lts-slim\nFROM ghcr.io/acme/node:12\nUSER app\n', '.github/workflows/ci.yml': 'jobs:\n  t:\n    services:\n      db:\n        image: postgres:9.6\n' },
  },
};

for (const [rule, { bad, good }] of Object.entries(CASES)) {
  test(`${rule} finds the flawed version and accepts the fixed one`, async () => {
    const hits = await found(bad);
    for (const file of Object.keys(bad)) assert.ok(hits.includes(`${rule}@${file}`), `${rule} missing in ${file}; got ${hits}`);
    assert.deepEqual(hits.filter((h) => !h.startsWith(rule)), [], 'no other check fires on these files');
    assert.deepEqual(await found(good), []);
  });
}

test('boundary findings explain themselves and can be silenced in the code', async () => {
  const r = RULES.find((x) => x.id === 'NMS-IAC-060');
  assert.equal(r.category, 'infrastructure');
  assert.match(r.fix, /endoflife\.date/);
  assert.deepEqual(await found({ Dockerfile: '# nemesis-ignore NMS-IAC-060\nFROM alpine:3.12\nUSER app\n' }), []);
});

test('an old image in an earlier build stage counts less', () => {
  const got = auditBoundary('Dockerfile', 'docker', 'FROM golang:1.20 AS b\nRUN go build\nFROM debian:buster\n');
  assert.deepEqual(got.map((r) => [r.line, r.severity]), [[1, 'low'], [3, 'medium']]);
});

test('hostile files do not stall the boundary checks', () => {
  const parts = ['SET totp_secret = ', 'CREATE TABLE api_keys (', 'SELECT COUNT(*) FROM users role: "admin" setup ', 'X-Forwarded-For remoteAddress ', 'webhook res.sendStatus(200); ', "x === '****' url ", 'mailparser mail.from ', 'FROM node:', 'FROM alpine:3.12', 'image: alpine:3.12'];
  for (const sep of ['', '\n']) {
    for (const p of parts) {
      const started = Date.now();
      auditBoundary('api/webhook.ts', 'ts', `mailparser setup\n${(p + sep).repeat(6000)}`);
      auditBoundary('docker-compose.yml', 'yaml', (p + sep).repeat(20000));
      assert.ok(Date.now() - started < 3000, `${JSON.stringify(p)} took ${Date.now() - started} ms`);
    }
  }
});

test('faults without an attacker get the question that fits them', () => {
  const asked = (ruleId) => isOperational({ ruleId });
  assert.ok(asked('NMS-WEB-087') && asked('NMS-WEB-086') && asked('NMS-IAC-060'));
  assert.ok(!asked('NMS-WEB-081') && !asked('NMS-WEB-082'));
});
