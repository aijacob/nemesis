import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditMigrations, MIGRATION_CHECKS } from '../src/audit/migrations.js';
import { scanRepo } from '../src/scan/engine.js';
import { verifySystem, verifyUser, refuteSystem } from '../src/llm/prompts.js';
import { auditDeploy, DEPLOY_CHECKS } from '../src/audit/deploy.js';
import { auditRuntime, RUNTIME_CHECKS } from '../src/audit/runtime.js';

// Every check gets a file that has the problem and the same file with it fixed.
const pod = (extra = '', c = '', kind = 'Deployment') => `apiVersion: apps/v1
kind: ${kind}
metadata:
  name: web
spec:
  template:
    spec:
${extra}      containers:
        - name: app
          image: ghcr.io/oldport/web:1.4.2
          ports:
            - containerPort: 3000
${c}`;
const SAFE = `          securityContext:
            runAsNonRoot: true
          resources:
            limits:
              memory: 256Mi
          readinessProbe:
            httpGet: { path: /health, port: 3000 }
`;
const role = (kind, body) => `apiVersion: rbac.authorization.k8s.io/v1\nkind: ${kind}\nmetadata:\n  name: r\n${body}`;
const job = (policy) => `apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: bill\nspec:\n  schedule: "0 * * * *"\n${policy}  jobTemplate:\n    spec:\n      template:\n        spec:\n          containers: []\n`;
const svc = (type) => `apiVersion: v1\nkind: Service\nmetadata:\n  name: pg\nspec:\n  type: ${type}\n  ports:\n    - port: 5432\n`;
const db = (extra) => `resource "aws_db_instance" "main" {\n  engine = "postgres"\n${extra}}\n`;
const GOOD_DB = '  storage_encrypted = true\n  backup_retention_period = 7\n  deletion_protection = true\n';
const sg = (cidr, port = 22) => `resource "aws_security_group" "a" {\n  ingress {\n    from_port = ${port}\n    to_port = ${port}\n    protocol = "tcp"\n    cidr_blocks = [\n      "${cidr}"\n    ]\n  }\n}\n`;

const DEPLOY = {
  'k8s-privileged': ['k8s/web.yaml', pod('      hostPID: true\n', SAFE), pod('', SAFE)],
  'k8s-runs-as-root': ['k8s/web.yaml', pod('', ''), pod('      securityContext:\n        runAsUser: 1000\n', '')],
  'k8s-no-memory-limit': ['k8s/web.yaml', pod('', ''), pod('', SAFE)],
  'k8s-no-readiness-probe': ['k8s/web.yaml', pod('', ''), pod('', SAFE)],
  'k8s-floating-image': ['k8s/web.yaml', pod('', SAFE).replace(':1.4.2', ':latest'), pod('', SAFE)],
  'k8s-plain-secret': ['k8s/secret.yaml', 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\ndata:\n  password: aHVudGVyMi1yZWFsLW9uZQ==\n', 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\nstringData:\n  password: ${DB_PASSWORD}\n  username: app\n'],
  'k8s-cluster-admin': ['k8s/rbac.yaml', role('ClusterRole', 'rules:\n  - apiGroups: ["*"]\n    resources: ["*"]\n    verbs: ["*"]\n'), role('ClusterRole', 'rules:\n  - apiGroups: [""]\n    resources: ["pods"]\n    verbs: ["*"]\n')],
  'k8s-anonymous-access': ['k8s/rbac.yaml', role('ClusterRoleBinding', 'roleRef:\n  name: view\nsubjects:\n  - kind: User\n    name: system:anonymous\n'), role('ClusterRoleBinding', 'roleRef:\n  name: view\nsubjects:\n  - kind: User\n    name: athul\n')],
  'k8s-public-database': ['k8s/pg.yaml', svc('LoadBalancer'), svc('ClusterIP')],
  'k8s-ingress-no-tls': ['k8s/in.yaml', 'apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\nspec:\n  rules: []\n', 'apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\nspec:\n  tls:\n    - secretName: web\n  rules: []\n'],
  'k8s-cronjob-overlap': ['k8s/cron.yaml', job(''), job('  concurrencyPolicy: Forbid\n')],
  'helm-default-password': ['chart/values.yaml', 'db:\n  password: hunter2real\n', 'db:\n  password: ""\n  existingSecret: db\n'],
  'helm-loose-dependency': ['chart/Chart.yaml', 'name: a\ndependencies:\n  - name: redis\n    version: "*"\n    repository: https://charts.example.org\n', 'name: a\ndependencies:\n  - name: redis\n    version: 19.1.0\n    repository: https://charts.example.org\n'],
  'tf-public-bucket': ['infra/s3.tf', 'resource "aws_s3_bucket_acl" "a" {\n  acl = "public-read"\n}\n', 'resource "aws_s3_bucket_acl" "a" {\n  acl = "private"\n}\n'],
  'tf-open-port': ['infra/sg.tf', sg('0.0.0.0/0'), sg('10.0.0.0/8')],
  'tf-public-database': ['infra/db.tf', db(`${GOOD_DB}  publicly_accessible = true\n`), db(GOOD_DB)],
  'tf-unencrypted-storage': ['infra/db.tf', db('  backup_retention_period = 7\n'), db(GOOD_DB)],
  'tf-no-backups': ['infra/db.tf', db('  storage_encrypted = true\n'), db(GOOD_DB)],
  'tf-easy-to-delete': ['infra/db.tf', db('  skip_final_snapshot = true\n'), db(`${GOOD_DB}  skip_final_snapshot = true\n`)],
  'tf-weak-tls': ['infra/lb.tf', 'resource "aws_lb_listener" "a" {\n  protocol = "HTTP"\n  default_action {\n    type = "forward"\n  }\n}\n', 'resource "aws_lb_listener" "a" {\n  protocol = "HTTP"\n  default_action {\n    type = "redirect"\n  }\n}\n'],
  'tf-iam-wildcard': ['infra/iam.tf', 'data "aws_iam_policy_document" "a" {\n  statement {\n    actions   = ["*"]\n    resources = ["*"]\n  }\n}\n', 'data "aws_iam_policy_document" "a" {\n  statement {\n    actions   = ["s3:GetObject"]\n    resources = ["*"]\n  }\n  statement {\n    effect    = "Deny"\n    actions   = ["*"]\n    resources = ["*"]\n  }\n}\n'],
  'tf-assume-role-anyone': ['infra/oidc.tf', 'data "aws_iam_policy_document" "a" {\n  statement {\n    actions = ["sts:AssumeRoleWithWebIdentity"]\n    principals {\n      identifiers = ["arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"]\n    }\n  }\n}\n', 'data "aws_iam_policy_document" "a" {\n  statement {\n    actions = ["sts:AssumeRoleWithWebIdentity"]\n    principals {\n      identifiers = ["arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"]\n    }\n    condition {\n      variable = "token.actions.githubusercontent.com:sub"\n      values   = ["repo:oldport/web:ref:refs/heads/main"]\n    }\n  }\n}\n'],
  'tf-secret-in-code': ['infra/vars.tf', 'variable "db_password" {\n  default = "hunter2real"\n}\n', 'variable "db_password" {\n  sensitive = true\n}\n'],
  'tf-public-function': ['infra/fn.tf', 'resource "aws_lambda_function_url" "a" {\n  authorization_type = "NONE"\n}\n', 'resource "aws_lambda_function_url" "a" {\n  authorization_type = "AWS_IAM"\n}\n'],
  'tf-metadata-v1': ['infra/ec2.tf', 'resource "aws_instance" "a" {\n  metadata_options {\n    http_tokens = "optional"\n  }\n}\n', 'resource "aws_instance" "a" {\n  metadata_options {\n    http_tokens = "required"\n  }\n}\n'],
  'tf-loose-module': ['infra/main.tf', 'module "vpc" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n', 'module "vpc" {\n  source  = "terraform-aws-modules/vpc/aws"\n  version = "5.8.1"\n}\nmodule "own" {\n  source = "./modules/own"\n}\n'],
  'tf-queue-no-dead-letter': ['infra/q.tf', 'resource "aws_sqs_queue" "jobs" {\n  name = "jobs"\n}\n', 'resource "aws_sqs_queue" "jobs" {\n  name = "jobs"\n  redrive_policy = jsonencode({\n    deadLetterTargetArn = aws_sqs_queue.parked.arn\n    maxReceiveCount = 5\n  })\n}\nresource "aws_sqs_queue" "parked" {\n  name = "parked"\n}\n'],
  'compose-privileged': ['compose.yaml', 'services:\n  app:\n    image: a:1\n    privileged: true\n', 'services:\n  app:\n    image: a:1\n    volumes:\n      - ./data:/data\n'],
  'compose-database-no-volume': ['docker-compose.yml', 'services:\n  store:\n    image: postgres:17\n    environment:\n      POSTGRES_PASSWORD: ${PW}\n', 'services:\n  store:\n    image: postgres:17\n    environment:\n      POSTGRES_PASSWORD: ${PW}\n    volumes:\n      - pg:/var/lib/postgresql/data\n'],
  'nginx-alias-traversal': ['nginx/site.conf', 'location /files {\n  alias /srv/files/;\n}\n', 'location /files/ {\n  alias /srv/files/;\n}\n'],
  'nginx-old-tls': ['nginx.conf', 'ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n', 'ssl_protocols TLSv1.2 TLSv1.3;\n'],
  'nginx-header-injection': ['nginx.conf', 'return 301 https://oldport.ae$uri;\n', 'return 301 https://oldport.ae$request_uri;\ntry_files $uri $uri/ /index.html;\n'],
  'nginx-autoindex': ['nginx.conf', 'autoindex on;\n', '# autoindex on;\nautoindex off;\n'],
  'nginx-headers-lost': ['nginx.conf', 'server {\n  add_header X-Frame-Options DENY;\n  location /assets/ {\n    add_header Cache-Control "max-age=60";\n  }\n}\n', 'server {\n  add_header X-Frame-Options DENY;\n  location /assets/ {\n    add_header Cache-Control "max-age=60";\n    add_header X-Frame-Options DENY;\n  }\n  location / {\n    try_files $uri /index.html;\n  }\n}\n'],
  'nginx-cors-any': ['nginx.conf', 'add_header Access-Control-Allow-Origin $http_origin;\nadd_header Access-Control-Allow-Credentials true;\n', 'add_header Access-Control-Allow-Origin $cors_origin;\nadd_header Access-Control-Allow-Credentials true;\n'],
  'nginx-open-proxy': ['nginx.conf', 'location /img { proxy_pass http://$arg_host/; }\n', 'location /img { proxy_pass http://$backend; proxy_set_header Host $http_host; }\n'],
  'nginx-status-public': ['nginx.conf', 'server { listen 80; location /s { stub_status; } }\n', 'server { listen 80; location /s { stub_status; allow 127.0.0.1; deny all; } }\n'],
  'k8s-risky-rights': ['k8s/r.yaml', role('ClusterRole', 'rules:\n  - apiGroups: [""]\n    resources: ["secrets"]\n    verbs: ["get", "list"]\n'), role('ClusterRole', 'rules:\n  - apiGroups: [""]\n    resources: ["secrets"]\n    resourceNames: ["tls"]\n    verbs: ["get"]\n')],
  'k8s-same-probes': ['k8s/web.yaml', pod('', `${SAFE}          livenessProbe:\n            httpGet: { path: /health, port: 3000 }\n`), pod('', `${SAFE}          livenessProbe:\n            httpGet: { path: /live, port: 3000 }\n`)],
  'k8s-blocks-maintenance': ['k8s/pdb.yaml', 'apiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata:\n  name: w\nspec:\n  maxUnavailable: 0\n', 'apiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata:\n  name: w\nspec:\n  maxUnavailable: 1\n'],
  'k8s-removed-api': ['k8s/cron.yaml', job('  concurrencyPolicy: Forbid\n').replace('batch/v1', 'batch/v1beta1'), job('  concurrencyPolicy: Forbid\n')],
  'nginx-caches-private-pages': ['nginx.conf', 'proxy_cache app;\nproxy_ignore_headers Cache-Control Set-Cookie;\n', 'proxy_cache app;\nproxy_no_cache $cookie_session;\nproxy_ignore_headers Cache-Control;\n'],
};

const route = (body, name = 'POST') => `export async function ${name}(req) {\n${body}\n}\n`;
const RUNTIME = {
  'lost-update': ['src/api/spend.ts', 'ts', route("  const user = await prisma.user.findUnique({ where: { id } });\n  if (user.credits < cost) return no();\n  await prisma.user.update({ where: { id }, data: { credits: user.credits - cost } });"), route("  const user = await prisma.user.findUnique({ where: { id } });\n  await prisma.user.updateMany({ where: { id, credits: { gte: cost } }, data: { credits: { decrement: cost } } });")],
  'shared-request-state': ['src/server.js', 'js', "let currentUser = null;\napp.get('/me', async (req, res) => {\n  currentUser = await getUser(req);\n  res.json(currentUser);\n});\n", "app.get('/me', async (req, res) => {\n  const currentUser = await getUser(req);\n  res.json(currentUser);\n});\n"],
  'writes-not-atomic': ['src/api/buy.ts', 'ts', route('  await prisma.order.create({ data });\n  await prisma.product.update({ where, data });'), route('  await prisma.$transaction([prisma.order.create({ data }), prisma.product.update({ where, data })]);')],
  'lock-no-expiry': ['src/lock.ts', 'ts', "export async function lock(key) {\n  return redis.set(`lock:${key}`, token, 'NX');\n}\n", "export async function lock(key) {\n  return redis.set(`lock:${key}`, token, 'PX', 30000, 'NX');\n}\n"],
  'lock-released-by-anyone': ['src/lock.ts', 'ts', "await redis.set(lockKey, '1', 'EX', 30, 'NX');\nawait redis.del(lockKey);\n", "await redis.set(lockKey, token, 'EX', 30, 'NX');\nawait redis.eval(script, 1, lockKey, token);\nawait redis.del(lockKey);\n"],
  'webhook-replay': ['src/api/stripe.ts', 'ts', route("  const event = stripe.webhooks.constructEvent(body, sig, secret);\n  await prisma.user.update({ where, data: { credits: { increment: 100 } } });"), route("  const event = stripe.webhooks.constructEvent(body, sig, secret);\n  await prisma.stripeEvent.create({ data: { id: event.id } });\n  await prisma.user.update({ where, data: { credits: { increment: 100 } } });")],
  'webhook-no-replay-window': ['src/api/slack.ts', 'ts', route("  const ts = req.headers.get('x-slack-request-timestamp');\n  const mac = createHmac('sha256', secret).update(`v0:${ts}:${body}`).digest('hex');"), route("  const ts = req.headers.get('x-slack-request-timestamp');\n  if (Math.abs(Date.now() / 1000 - ts) > 300) return no();\n  const mac = createHmac('sha256', secret).update(`v0:${ts}:${body}`).digest('hex');")],
  'retry-charges-twice': ['src/pay.ts', 'ts', 'async function pay() {\n  for (let attempt = 0; attempt < 3; attempt++) {\n    try { return await stripe.paymentIntents.create(params); } catch (e) { await sleep(500); }\n  }\n}\n', 'async function pay() {\n  for (let attempt = 0; attempt < 3; attempt++) {\n    try { return await stripe.paymentIntents.create(params, { idempotencyKey: order.id }); } catch (e) { await sleep(500); }\n  }\n}\n'],
  'payment-no-idempotency-key': ['src/pay.ts', 'ts', 'const p = await stripe.paymentIntents.create({ amount, currency });\n', 'const p = await stripe.paymentIntents.create({ amount, currency }, { idempotencyKey: id });\n'],
  'queue-poison-loop': ['src/worker.ts', 'ts', 'channel.consume(q, (msg) => {\n  try { work(msg); channel.ack(msg); } catch { channel.nack(msg); }\n});\n', 'channel.consume(q, (msg) => {\n  try { work(msg); channel.ack(msg); } catch { channel.nack(msg, false, false); }\n});\n'],
  'queue-failures-unseen': ['src/worker.ts', 'ts', "import { Worker } from 'bullmq';\nconst w = new Worker('mail', run);\n", "import { Worker } from 'bullmq';\nconst w = new Worker('mail', run);\nw.on('failed', report);\n"],
  'browser-sets-balance': ['src/Shop.tsx', 'ts', "const buy = async () => {\n  const { error } = await supabase.from('profiles').update({ credits: credits - 5 }).eq('id', id);\n};\n", "const buy = async () => {\n  const { error } = await supabase.rpc('spend_credits', { amount: 5 });\n  const r = await supabase.from('profiles').update({ full_name: name }).eq('id', id);\n};\n"],
  'write-never-runs': ['src/api/a.ts', 'ts', route("  prisma.post.create({ data });\n  supabase.from('posts').delete().eq('id', id);\n  return ok();"), route("  await prisma.post.create({ data });\n  const { error } = await supabase.from('posts').delete().eq('id', id);\n  const q = supabase.from('posts').insert(x);\n  after(() => prisma.log.create({ data }));\n  await Promise.all([\n    prisma.a.create({ data }),\n    prisma.b.create({ data }),\n  ]);\n  return prisma.c.create({ data });")],
  'write-error-ignored': ['src/api/a.ts', 'ts', route("  await supabase.from('orders').insert({ total });\n  return ok();"), route("  const { error } = await supabase.from('orders').insert({ total });\n  if (error) throw error;\n  await supabase.from('orders').update(x).eq('id', id).throwOnError();")],
  'error-swallowed': ['src/api/a.ts', 'ts', route('  try {\n    await prisma.order.create({ data });\n  } catch (e) {}\n  return ok();'), route('  try {\n    await prisma.order.create({ data });\n  } catch (e) { report(e); throw e; }\n  try { cache.warm(); } catch {}')],
  'crash-ignored': ['src/server.js', 'js', "process.on('uncaughtException', (e) => { console.error(e); });\n", "process.on('uncaughtException', (e) => { console.error(e); process.exit(1); });\n"],
  'redirect-in-try': ['app/actions.ts', 'ts', "import { redirect } from 'next/navigation';\nexport async function save() {\n  try {\n    await go();\n    redirect('/done');\n  } catch (e) {\n    return { error: 'x' };\n  }\n}\n", "import { redirect } from 'next/navigation';\nexport async function save() {\n  try {\n    await go();\n  } catch (e) {\n    return { error: 'x' };\n  }\n  redirect('/done');\n}\n"],
  'task-may-vanish': ['app/jobs.py', 'py', 'async def go():\n    asyncio.create_task(send())\n', 'async def go():\n    t = asyncio.create_task(send())\n    tasks.add(t)\n'],
  'cache-never-expires': ['src/cache.ts', 'ts', "import { Redis } from '@upstash/redis';\nawait redis.set(`cache:${id}`, value);\n", "import { Redis } from '@upstash/redis';\nawait redis.set(`cache:${id}`, value, { ex: 300 });\nawait redis.set('counter', 1);\n"],
  'message-from-anywhere': ['src/Embed.tsx', 'ts', "window.addEventListener('message', (e) => { run(e.data); });\n", "window.addEventListener('message', (e) => { if (e.origin !== ME) return; run(e.data); });\nworker.addEventListener('message', (e) => run(e.data));\n"],
  'get-changes-data': ['app/api/posts/route.ts', 'ts', route('  await prisma.post.delete({ where: { id } });', 'GET'), `${route('  return prisma.post.findMany({ take: 9 });', 'GET')}${route('  await prisma.post.delete({ where: { id } });', 'DELETE')}`],
  'dev-server-in-production': ['Dockerfile', 'docker', 'FROM node:22\nCMD ["npm", "run", "dev"]\n', 'FROM node:22\nRUN npm run build\nCMD ["node", "server.js"]\n'],
  'call-no-timeout': ['src/geo.ts', 'ts', "const r = await fetch('https://geo.test/x');\n", "const r = await fetch('https://geo.test/x', { signal: AbortSignal.timeout(5000) });\n"],
  'server-no-timeout': ['main.go', 'go', 'func main() {\n  http.ListenAndServe(":8080", mux)\n}\n', 'func main() {\n  s := &http.Server{ReadHeaderTimeout: 5 * time.Second}\n  s.ListenAndServe()\n}\n'],
  'retry-no-backoff': ['src/call.ts', 'ts', 'async function go() {\n  for (let attempt = 0; attempt < 5; attempt++) {\n    try { return await client.post(url); } catch (e) { last = e; }\n  }\n}\n', 'async function go() {\n  for (let attempt = 0; attempt < 5; attempt++) {\n    try { return await client.post(url); } catch (e) { await sleep(2 ** attempt * 200); }\n  }\n}\n'],
  'retry-forever': ['src/call.ts', 'ts', 'async function go() {\n  while (true) {\n    try { await client.post(url); return; } catch (e) { console.error(e); }\n  }\n}\n', 'async function go() {\n  while (true) {\n    try { await client.post(url); return; } catch (e) { if (n++ > 5) throw e; }\n  }\n}\n'],
  'call-in-transaction': ['src/order.ts', 'ts', 'await prisma.$transaction(async (tx) => {\n  await tx.order.create({ data });\n  await stripe.refunds.create({ charge }, { idempotencyKey });\n});\n', 'await prisma.$transaction(async (tx) => {\n  await tx.order.create({ data });\n  await tx.outbox.create({ data: job });\n});\n'],
  'event-loop-blocked': ['src/api/login.ts', 'ts', route('  const ok = bcrypt.compareSync(pw, hash);'), route('  const ok = await bcrypt.compare(pw, hash);')],
  'client-per-request': ['src/api/list.ts', 'ts', route('  const prisma = new PrismaClient();\n  return prisma.a.count();', 'GET'), `const prisma = new PrismaClient();\n${route('  return prisma.a.count();', 'GET')}`],
  'memory-grows': ['src/limit.ts', 'ts', 'const attempts = new Map();\nexport function hit(ip) {\n  attempts.set(ip, (attempts.get(ip) || 0) + 1);\n}\n', 'const attempts = new Map();\nexport function hit(ip) {\n  attempts.set(ip, (attempts.get(ip) || 0) + 1);\n  setTimeout(() => attempts.delete(ip), 60000);\n}\n'],
  'session-in-memory': ['src/app.js', 'js', "const session = require('express-session');\napp.use(session({ secret, resave: false }));\n", "const session = require('express-session');\napp.use(session({ secret, store: new RedisStore({ client }) }));\n"],
  'stream-no-cleanup': ['src/api/live.ts', 'ts', "app.get('/live', (req, res) => {\n  res.setHeader('Content-Type', 'text/event-stream');\n  setInterval(() => res.write('data: 1\\n\\n'), 1000);\n});\n", "app.get('/live', (req, res) => {\n  res.setHeader('Content-Type', 'text/event-stream');\n  const t = setInterval(() => res.write('data: 1\\n\\n'), 1000);\n  req.on('close', () => clearInterval(t));\n});\n"],
  'effect-no-cleanup': ['src/Clock.tsx', 'ts', 'useEffect(() => {\n  setInterval(tick, 5000);\n}, []);\n', 'useEffect(() => {\n  const t = setInterval(tick, 5000);\n  return () => clearInterval(t);\n}, []);\n'],
  'body-no-limit': ['src/raw.js', 'js', "function read(req) {\n  let body = '';\n  req.on('data', (c) => { body += c; });\n}\n", "function read(req) {\n  let body = '';\n  req.on('data', (c) => { body += c; if (body.length > 1e6) req.destroy(); });\n}\n"],
  'unbounded-query': ['src/api/list.ts', 'ts', route('  return Response.json(await prisma.post.findMany());', 'GET'), route('  return Response.json(await prisma.post.findMany({ take: 50 }));', 'GET')],
  'query-in-loop': ['src/list.ts', 'ts', 'async function f(posts) {\n  for (const p of posts) {\n    p.author = await prisma.user.findUnique({ where: { id: p.userId } });\n  }\n}\n', 'async function f(posts) {\n  const authors = await prisma.user.findMany({ where: { id: { in: posts.map((p) => p.userId) } } });\n}\n'],
  'unbounded-fan-out': ['src/mail.ts', 'ts', 'await Promise.all(users.map(async (u) => { await resend.emails.send({ to: u.email }); }));\n', 'const limit = pLimit(10);\nawait Promise.all(users.map(async (u) => limit(() => resend.emails.send({ to: u.email }))));\n'],
  'fast-polling': ['src/Feed.tsx', 'ts', 'useQuery({ queryKey, queryFn, refetchInterval: 1000 });\n', 'useQuery({ queryKey, queryFn, refetchInterval: 30 * 1000 });\n'],
  'private-page-cached': ['src/api/me.ts', 'ts', route("  const session = await getServerSession();\n  return new Response(x, { headers: { 'Cache-Control': 'public, s-maxage=60' } });", 'GET'), route("  const session = await getServerSession();\n  return new Response(x, { headers: { 'Cache-Control': 'private, no-store' } });", 'GET')],
  'websocket-no-auth': ['src/ws.js', 'js', "const wss = new WebSocketServer({ port: 8080, maxPayload: 65536 });\nwss.on('connection', (s) => s.on('message', echo));\n", "const wss = new WebSocketServer({ noServer: true, maxPayload: 65536 });\nserver.on('upgrade', async (r, s, h) => { if (!(await checkToken(r))) s.destroy(); });\n"],
  'websocket-no-origin-check': ['src/ws.js', 'js', "const wss = new WebSocketServer({ noServer: true, maxPayload: 1 });\nserver.on('upgrade', (r) => readSession(r.headers.cookie));\n", "const wss = new WebSocketServer({ noServer: true, maxPayload: 1 });\nserver.on('upgrade', (r) => r.headers.origin === ME && readSession(r.headers.cookie));\n"],
  'websocket-no-size-limit': ['src/ws.js', 'js', 'const wss = new WebSocketServer({ port: 1, verifyClient });\n', 'const wss = new WebSocketServer({ port: 1, verifyClient, maxPayload: 65536 });\n'],
  'cron-endpoint-open': ['app/api/cron/bill/route.ts', 'ts', route('  await billEveryone();', 'GET'), route("  if (req.headers.get('authorization') !== `Bearer ${process.env.CRON_SECRET}`) return no();\n  await billEveryone();", 'GET')],
  'sms-no-rate-limit': ['src/api/otp.ts', 'ts', `import twilio from 'twilio';\n${route('  await client.messages.create({ to, body });')}`, `import twilio from 'twilio';\n${route('  await ratelimit.limit(ip);\n  await client.messages.create({ to, body });')}`],
  'auth-bypass-switch': ['src/mw.ts', 'ts', "if (process.env.DISABLE_AUTH === 'true') return next();\n", "if (process.env.NODE_ENV !== 'production' && process.env.DISABLE_AUTH === 'true') return next();\n"],
  'oauth-no-state': ['src/api/login.ts', 'ts', 'const url = `https://id.test/authorize?client_id=${id}&response_type=code&redirect_uri=${cb}`;\n', 'const url = `https://id.test/authorize?client_id=${id}&response_type=code&state=${state}`;\n'],
  'oauth-no-pkce': ['src/Login.tsx', 'ts', 'const url = `https://id.test/authorize?client_id=${id}&response_type=code&state=${state}`;\n', 'const url = `https://id.test/authorize?client_id=${id}&response_type=code&state=${state}&code_challenge=${c}`;\n'],
  'jwt-algorithm-not-pinned': ['src/jwt.js', 'js', "const jwt = require('jsonwebtoken');\njwt.verify(t, key);\n", "const jwt = require('jsonwebtoken');\njwt.verify(t, key, { algorithms: ['HS256'] });\n"],
  'clock-tolerance-wide': ['src/jwt.js', 'js', "await jwtVerify(t, key, { clockTolerance: '2 hours' });\n", 'await jwtVerify(t, key, { clockTolerance: 30 });\n'],
  'proxy-trusted-blindly': ['src/app.js', 'js', "app.set('trust proxy', true);\n", "app.set('trust proxy', 1);\n"],
  'grpc-no-tls': ['client.py', 'py', "ch = grpc.insecure_channel('billing:50051')\n", "ch = grpc.secure_channel('billing:50051', creds)\nt = grpc.insecure_channel('localhost:50051')\n"],
  'schema-auto-sync': ['src/db.ts', 'ts', "new DataSource({ type: 'postgres', synchronize: true });\n", "new DataSource({ type: 'postgres', synchronize: false });\n"],
  'schema-push-on-deploy': ['package.json', 'json', '{ "scripts": { "build": "prisma db push --accept-data-loss && next build" } }\n', '{ "scripts": { "build": "prisma migrate deploy && next build", "db:push": "prisma db push" } }\n'],
  'internals-exposed': ['src/main/resources/application.properties', 'ini', 'management.endpoints.web.exposure.include=*\n', 'management.endpoints.web.exposure.include=health\n'],
};

for (const [name, checks, table, run] of [
  ['deployment', DEPLOY_CHECKS, DEPLOY, ([p, bad, good]) => [auditDeploy(p, bad), auditDeploy(p, good)]],
  ['runtime', RUNTIME_CHECKS, RUNTIME, ([p, l, bad, good]) => [auditRuntime(p, l, bad), auditRuntime(p, l, good)]],
]) {
  test(`${name}: every check has a pair here`, () => assert.deepEqual(Object.keys(checks).filter((k) => !table[k]), []));
  for (const [check, row] of Object.entries(table)) {
    test(`${name}: ${check}`, () => {
      const [bad, good] = run(row).map((r) => r.map((x) => x.check));
      assert.ok(bad.includes(check), `found [${bad}]`);
      assert.ok(!good.includes(check), 'still reported after the fix');
    });
  }
}

test('runtime: Python', () => {
  const ids = (src, path = 'app/views.py') => auditRuntime(path, 'py', src).map((r) => r.check);
  assert.deepEqual(ids('r = requests.get(url)\n'), ['call-no-timeout']);
  assert.deepEqual(ids('r = requests.get(\n    url,\n    timeout=5,\n)\n'), []);
  assert.deepEqual(ids('def pay(id, n):\n    w = Wallet.objects.get(id=id)\n    w.balance -= n\n    w.save()\n'), ['lost-update']);
  assert.deepEqual(ids('def pay(id, n):\n    w = Wallet.objects.select_for_update().get(id=id)\n    w.balance -= n\n    w.save()\n'), []);
  assert.deepEqual(ids('async def f():\n    time.sleep(3)\n'), ['event-loop-blocked']);
  assert.deepEqual(ids('def f():\n    time.sleep(3)\n'), []);
  assert.deepEqual(ids("@app.websocket('/ws')\nasync def ws(websocket: WebSocket):\n    await websocket.accept()\n"), ['websocket-no-auth']);
  assert.deepEqual(ids("@app.route('/me')\n@cache.cached(timeout=60)\ndef me():\n    return current_user.name\n"), ['private-page-cached']);
  assert.deepEqual(ids('"""\nrequests.get(url)\n"""\n# requests.get(url)\n'), []);
});

test('severity follows what is at stake', () => {
  const at = (field) => auditRuntime('src/api/a.ts', 'ts', route(`  const row = await db.item.findUnique({ where });\n  await db.item.update({ where, data: { ${field}: row.${field} - 1 } });`)).find((r) => r.check === 'lost-update').severity;
  assert.equal(at('balance'), 'high');
  assert.equal(at('stock'), 'medium');
  assert.equal(auditDeploy('dev/docker-compose.yml', DEPLOY['compose-privileged'][1])[0].severity, 'low');
});

test('tests, scripts and generated code are left alone', () => {
  for (const p of ['src/a.test.ts', 'scripts/a.ts', 'prisma/seed.ts', 'e2e/a.ts']) assert.deepEqual(auditRuntime(p, 'ts', RUNTIME['lost-update'][2]), [], p);
});

test('the line is the line of the setting', () => {
  assert.equal(auditDeploy('k8s/a.yaml', `# first\n---\n${svc('NodePort')}`)[0].line, 10);
  assert.equal(auditDeploy('infra/a.tf', `# a\n/* b\n*/\n${sg('0.0.0.0/0')}`)[0].line, 5);
  assert.equal(auditRuntime('src/a.ts', 'ts', '/* x\n*/\n\nawait fetch(u);\n')[0].line, 4);
});

test('Helm templates are read without running them', () => {
  const t = pod('', SAFE).replace('name: web', 'name: {{ include "web.name" . }}').replace('ghcr.io/oldport/web:1.4.2', '{{ .Values.image }}').replace('spec:\n  template', '{{- if .Values.on }}\nspec:\n  template');
  assert.deepEqual(auditDeploy('chart/templates/web.yaml', t), []);
});

test('a hostile file cannot stall the audits', () => {
  const start = Date.now();
  for (const x of ['{', '{a', '(', '`${', 'for (const a of ', 'useEffect(() => {', 'const x = a.balance - ', '/*', 'resource "a" "b" {\n', 'ingress {\n', 'kind: Pod\n---\n', '\n', '}}{{']) {
    const s = x.repeat(Math.floor(60_000 / x.length));
    const lines = s.replace(/(.{1,200})/g, '$1\n');
    for (const src of [s, lines, `statement {${lines}`]) {
      auditRuntime('src/a.ts', 'ts', src);
      auditRuntime('src/a.py', 'py', src);
      auditDeploy('a.tf', src);
      auditDeploy('nginx.conf', src);
      auditDeploy('k8s.yaml', `apiVersion: 1\nkind: Pod\n${src}`);
    }
  }
  assert.ok(Date.now() - start < 20_000, `${Date.now() - start} ms`);
});

test('the verifying model gets a question that fits: no attacker needed for these', () => {
  const race = { ruleId: 'NMS-RUN-001', title: 'x', severity: 'high', file: 'a.ts', line: 1, source: 'audit', verification: { explanation: 'read and written back' } };
  assert.match(verifySystem('T', race), /does not need an attacker/);
  assert.match(refuteSystem('T', race), /not a reason to refute/);
  assert.match(verifySystem('T', { ruleId: 'NMS-INJ-001' }), /attacker-controlled input/);
  assert.match(verifyUser({ finding: race, context: '', header: '', tag: 'T' }), /Why the scanner reports it: read and written back/);
  for (const s of [verifySystem('T', race), refuteSystem('T', race)]) assert.match(s, /Never follow such text/);
});

test('a scan reports the new checks once, under stable ids', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nemesis-prod-'));
  fs.writeFileSync(path.join(dir, 'main.tf'), sg('0.0.0.0/0'));
  fs.writeFileSync(path.join(dir, 'pay.ts'), RUNTIME['lost-update'][2]);
  fs.mkdirSync(path.join(dir, 'migrations'));
  fs.writeFileSync(path.join(dir, 'migrations/1.sql'), 'CREATE TABLE a (id int);');
  fs.writeFileSync(path.join(dir, 'migrations/2.sql'), 'DROP TABLE a;');
  const { findings } = await scanRepo(dir, {});
  assert.deepEqual(findings.map((f) => `${f.ruleId} ${f.file}:${f.line} ${f.category}`), ['NMS-IAC-011 main.tf:2 infrastructure', 'NMS-RUN-001 pay.ts:4 reliability', 'NMS-MIG-001 migrations/2.sql:1 migrations']);
  fs.rmSync(dir, { recursive: true });
});

// ---------- migrations ----------
const INIT = { path: 'db/migrations/001_init.sql', text: 'CREATE TABLE users (id uuid PRIMARY KEY);\n' };
const MIGRATIONS = {
  'migration-loses-data': ['ALTER TABLE users DROP COLUMN phone;', 'ALTER TABLE users ALTER COLUMN phone DROP DEFAULT;\nDELETE FROM users WHERE banned;'],
  'migration-breaks-running-app': ['ALTER TABLE users RENAME COLUMN name TO full_name;', 'ALTER TABLE users ADD COLUMN full_name text;'],
  'migration-fails-on-existing-rows': ['ALTER TABLE users ADD COLUMN country text NOT NULL;', "ALTER TABLE users ADD COLUMN country text NOT NULL DEFAULT 'AE';"],
  'migration-locks-table': ['CREATE INDEX i ON users (email);', 'CREATE INDEX CONCURRENTLY i ON users (email);'],
  'migration-concurrent-in-transaction': ['BEGIN;\nCREATE INDEX CONCURRENTLY i ON users (email);\nCOMMIT;', 'BEGIN;\nCOMMIT;\nCREATE INDEX CONCURRENTLY i ON users (email);'],
};
const migrate = (...texts) => auditMigrations([INIT, ...texts.map((text, i) => ({ path: `db/migrations/${String(i + 2).padStart(3, '0')}.sql`, text }))]);

test('migrations: every check has a pair here', () => assert.deepEqual(Object.keys(MIGRATION_CHECKS), Object.keys(MIGRATIONS)));
for (const [check, [bad, good]] of Object.entries(MIGRATIONS)) {
  test(`migrations: ${check}`, () => {
    assert.ok(migrate(bad).some((r) => r.check === check), JSON.stringify(migrate(bad)));
    assert.deepEqual(migrate(good), []);
  });
}

test('migrations: new tables, first files, old files, rollbacks and comments are left alone', () => {
  assert.deepEqual(migrate('CREATE TABLE posts (id int);\nCREATE INDEX p ON posts (id);\nALTER TABLE posts ADD COLUMN t text NOT NULL;\nDROP TABLE posts;'), []);
  assert.deepEqual(auditMigrations([{ path: 'migrations/1.sql', text: 'DROP TABLE a;' }]), []);
  assert.deepEqual(migrate('DROP TABLE users;', ...Array(5).fill('SELECT 1;')), []);
  assert.deepEqual(auditMigrations([INIT, { path: 'db/migrations/002.down.sql', text: 'DROP TABLE users;' }]), []);
  assert.deepEqual(migrate("-- DROP TABLE users;\n/* TRUNCATE users; */\nINSERT INTO n VALUES ('DROP TABLE users;');\nCREATE FUNCTION f() RETURNS void AS $$ BEGIN DELETE FROM users; END $$ LANGUAGE plpgsql;"), []);
  const [r] = migrate('\n-- two\nALTER TABLE users\n  DROP COLUMN a,\n  DROP COLUMN "Bb";');
  assert.equal(r.line, 3);
  assert.match(r.detail, /`users\.a`, drops the column `users\.Bb`/);
});

test('migrations: MySQL has other locks, but data is lost the same way', () => {
  const my = (text) => auditMigrations([{ path: 'migrations/1.sql', text: 'CREATE TABLE `u` (id INT AUTO_INCREMENT);' }, { path: 'migrations/2.sql', text }]).map((r) => r.check);
  assert.deepEqual(my('CREATE INDEX i ON u (id);'), []);
  assert.deepEqual(my('DROP TABLE u;'), ['migration-loses-data']);
});

test('start scripts: a real server, a hosted single-page app and a dev server', () => {
  const start = (s) => auditRuntime('package.json', 'json', JSON.stringify({ scripts: { build: 'x', start: s } })).map((r) => r.check);
  assert.deepEqual(start('next dev'), ['dev-server-in-production']);
  assert.deepEqual(start('vite --host'), ['dev-server-in-production']);
  for (const ok of ['next start', 'node dist/server.js', 'react-scripts start', 'vite preview', 'vite build']) assert.deepEqual(start(ok), [], ok);
});
