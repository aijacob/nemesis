// Deployment files: Kubernetes manifests, Helm charts, Terraform, Compose, nginx and database migrations that run on
// deploy. Each is read as a structure, so a finding names the resource and one check can combine several settings.
//
// Two kinds of result. Most are security holes. The ones marked `area: 'reliability'` are the settings whose absence
// turns a small fault into an outage: no health probe, no memory limit, no backups.
import { parseYaml, get, lineOf, text, entries, items } from './yaml.js';

/** key -> severity, title, cwe, why it matters, how to fix it. The CLI and the docs both read this table. */
export const DEPLOY_CHECKS = {
  // ---------- Kubernetes ----------
  'k8s-privileged': { severity: 'high', cwe: 'CWE-250', title: 'Kubernetes workload can take over its node', why: 'A privileged container, a host namespace or the host\'s own files give whoever breaks into this app the whole machine, and with it every other pod on it.', fix: 'Remove `privileged`, `hostNetwork`, `hostPID`, `hostIPC` and the host path. Set `allowPrivilegeEscalation: false` and `capabilities: { drop: [ALL] }`, then add back only the one capability the app needs.' },
  'k8s-runs-as-root': { severity: 'low', cwe: 'CWE-250', title: 'Kubernetes workload may run as root', why: 'Nothing here stops the container from running as root, so a bug in the app is a bug with root rights inside the container.', fix: 'Set `securityContext: { runAsNonRoot: true, allowPrivilegeEscalation: false }` on the pod or container.' },
  'k8s-plain-secret': { severity: 'high', cwe: 'CWE-312', title: 'Kubernetes Secret with its value in the repository', why: 'Base64 is an encoding, not encryption. Everyone who can read this repository can read the secret.', fix: 'Rotate the value, then keep it out of git: External Secrets, Sealed Secrets, SOPS, or `kubectl create secret` from your secret manager.' },
  'k8s-cluster-admin': { severity: 'high', cwe: 'CWE-269', title: 'Kubernetes role that can do everything', why: 'Whoever takes over a pod with this role controls the cluster: every secret, every workload.', fix: 'List the exact `resources` and `verbs` the workload uses. Keep `cluster-admin` for people, not for pods.' },
  'k8s-anonymous-access': { severity: 'critical', cwe: 'CWE-306', title: 'Kubernetes role given to anonymous users', why: 'Requests with no login get this role. If the API server can be reached, so can everything the role allows.', fix: 'Remove `system:anonymous` and `system:unauthenticated` from the subjects.' },
  'k8s-public-database': { severity: 'high', cwe: 'CWE-284', title: 'Database service reachable from outside the cluster', why: 'A LoadBalancer or NodePort service on a database port puts the database on the network, where scanners find it within hours.', fix: 'Use `type: ClusterIP`. For your own access use `kubectl port-forward` or a VPN.' },
  'k8s-ingress-no-tls': { severity: 'medium', cwe: 'CWE-319', title: 'Ingress without TLS', why: 'Traffic to these hosts, logins included, can travel unencrypted.', fix: 'Add a `tls:` block with a certificate (cert-manager issues and renews them), and redirect HTTP to HTTPS.' },
  'k8s-floating-image': { severity: 'low', cwe: 'CWE-1104', title: 'Kubernetes image with no fixed version', why: '`latest` changes underneath you: two pods of one deployment can run different code, and there is no version to roll back to.', fix: 'Use a version tag or a digest, and change it on each release.' },
  'k8s-no-memory-limit': { severity: 'low', cwe: 'CWE-770', title: 'Kubernetes container without a memory limit', why: 'One leaking or attacked pod can use up the node and take its neighbours down. Without requests, autoscaling has nothing to measure either.', fix: 'Set `resources.requests` for cpu and memory, and `resources.limits.memory`.', area: 'reliability' },
  'k8s-no-readiness-probe': { severity: 'low', cwe: null, title: 'Kubernetes workload without a readiness probe', why: 'Traffic reaches a new pod before the app can answer, so every rolling deploy drops requests, and a stuck pod stays in rotation.', fix: 'Add a `readinessProbe` on a cheap health endpoint. Add a `livenessProbe` that checks only the process itself, never the database.', area: 'reliability' },
  'k8s-cronjob-overlap': { severity: 'low', cwe: 'CWE-362', title: 'Kubernetes CronJob can overlap itself', why: 'The default is to start the next run even when the last one is still going. Two runs at once send mail twice or bill twice.', fix: 'Set `concurrencyPolicy: Forbid` (and `startingDeadlineSeconds`), and make the job safe to run twice.', area: 'reliability' },
  'k8s-risky-rights': { severity: 'medium', cwe: 'CWE-269', title: 'Kubernetes role that leads to full control', why: 'Reading secrets, starting pods or opening a shell in them is enough to take over other apps in the cluster, and often the cluster.', fix: 'Name the one secret with `resourceNames`, and drop `pods/exec` and the right to create pods, roles or bindings.' },
  'k8s-same-probes': { severity: 'low', cwe: null, title: 'Kubernetes restarts pods that are only busy', why: 'The liveness probe asks the same question as the readiness probe. Under load, or while the database is slow, all pods fail it together and are restarted, which makes it worse.', fix: 'Let the liveness probe check only that the process answers, on its own path, with a higher `failureThreshold`.', area: 'reliability' },
  'k8s-blocks-maintenance': { severity: 'low', cwe: null, title: 'Disruption budget that allows no disruption', why: 'Nodes can then never be emptied, so cluster upgrades and security patches of the nodes hang.', fix: 'Run at least two replicas and set `maxUnavailable: 1`.', area: 'reliability' },
  'k8s-removed-api': { severity: 'medium', cwe: null, title: 'Kubernetes API version that no longer exists', why: 'The cluster refuses this file, or will after its next upgrade, in the middle of a deploy.', fix: 'Change `apiVersion` to the current one, and check the fields that moved.', area: 'reliability' },
  // ---------- Helm ----------
  'helm-default-password': { severity: 'medium', cwe: 'CWE-1392', title: 'Password written in Helm values', why: 'Everyone who installs the chart without changing it gets the same password, and it stays in git.', fix: 'Leave the value empty and fail the install with `required`, or point to an `existingSecret`.' },
  'helm-loose-dependency': { severity: 'low', cwe: 'CWE-1104', title: 'Helm dependency not pinned or fetched over HTTP', why: 'The next `helm dependency update` can bring in other code than the one you tested.', fix: 'Use an exact `version`, an https or oci repository, and commit Chart.lock.' },
  // ---------- Terraform ----------
  'tf-public-bucket': { severity: 'high', cwe: 'CWE-732', title: 'Storage bucket open to everyone', why: 'Anyone on the internet can read (or list, or write) what is stored here. Open buckets are found by scanners, not by luck.', fix: 'Keep the bucket private with all four public access blocks on, and serve files through signed URLs or a CDN with its own identity.' },
  'tf-open-port': { severity: 'high', cwe: 'CWE-284', title: 'Firewall open to the internet on a sensitive port', why: 'SSH, remote desktop and database ports that everyone can reach are attacked around the clock.', fix: 'Limit the source to your own addresses, a VPN or the app\'s security group. For shell access use a session manager instead of an open port.' },
  'tf-public-database': { severity: 'high', cwe: 'CWE-284', title: 'Database with a public address', why: 'The password is then the only thing between the internet and your data.', fix: 'Set `publicly_accessible = false` (or remove the open network) and connect from inside the VPC.' },
  'tf-unencrypted-storage': { severity: 'medium', cwe: 'CWE-311', title: 'Stored data not encrypted', why: 'A copied snapshot or disk can be read as it is. On most databases encryption can only be chosen when they are created, so later means a migration.', fix: 'Set `storage_encrypted = true` (or `encrypted = true`), with your own KMS key if you need to control access to it.' },
  'tf-weak-tls': { severity: 'medium', cwe: 'CWE-319', title: 'Traffic allowed without TLS, or with an old version of it', why: 'What passes through here can be read or changed on the way.', fix: 'Serve HTTPS only with TLS 1.2 or newer, and make the plain HTTP listener a redirect.' },
  'tf-iam-wildcard': { severity: 'high', cwe: 'CWE-269', title: 'Cloud role that can do everything', why: 'One stolen key or one bug in the app becomes the whole cloud account.', fix: 'List the exact actions and the exact resource names the workload uses.' },
  'tf-assume-role-anyone': { severity: 'critical', cwe: 'CWE-284', title: 'Cloud role that outsiders can take on', why: 'The trust policy does not say who may use this role, so another account (or any repository on GitHub) can.', fix: 'Name the exact principal. For GitHub Actions add a condition on `token.actions.githubusercontent.com:sub` with your organisation, repository and branch.' },
  'tf-secret-in-code': { severity: 'high', cwe: 'CWE-798', title: 'Secret written in Terraform', why: 'It is in git, in the plan output and in the state file.', fix: 'Rotate it. Read it from a secret manager with a data source, or pass it as a `sensitive` variable without a default.' },
  'tf-public-function': { severity: 'medium', cwe: 'CWE-306', title: 'Cloud function or API anyone can call', why: 'No login is needed at the gateway. If the code does not check the caller either, the function and its bill are open to everyone.', fix: 'Use IAM or an authorizer, or make sure the function checks every request itself and has a rate limit.' },
  'tf-metadata-v1': { severity: 'medium', cwe: 'CWE-918', title: 'Server answers the old metadata service', why: 'With version 1 a single SSRF bug in the app hands out the server\'s cloud credentials. That is how the Capital One breach worked.', fix: 'Set `http_tokens = "required"` in `metadata_options`.' },
  'tf-no-backups': { severity: 'medium', cwe: null, title: 'Database without automatic backups', why: 'A bad migration, a wrong delete or an attacker leaves nothing to go back to.', fix: 'Set a `backup_retention_period` of 7 days or more (or turn on point-in-time recovery), and try a restore once.', area: 'reliability' },
  'tf-easy-to-delete': { severity: 'low', cwe: null, title: 'Database or bucket can be deleted by one bad plan', why: 'A renamed resource or a wrong workspace makes Terraform delete and recreate it, and there is no last snapshot.', fix: 'Set `deletion_protection = true` and `skip_final_snapshot = false`, and `lifecycle { prevent_destroy = true }` on anything that holds data.', area: 'reliability' },
  'tf-loose-module': { severity: 'low', cwe: 'CWE-1104', title: 'Terraform module or provider without a version', why: 'The next `init` can bring different code that runs with your cloud admin rights.', fix: 'Set `version` on registry modules and providers, add `?ref=<commit>` to git sources, and commit `.terraform.lock.hcl`.' },
  'tf-queue-no-dead-letter': { severity: 'low', cwe: null, title: 'Queue without a dead letter queue', why: 'A message that always fails is retried until it expires. It costs money, blocks others in a FIFO queue, and then disappears without a trace.', fix: 'Add a `redrive_policy` with a second queue and `maxReceiveCount` of about 5, and an alarm on that queue.', area: 'reliability' },
  // ---------- Compose ----------
  'compose-privileged': { severity: 'high', cwe: 'CWE-250', title: 'Compose service can take over its host', why: 'A privileged container, the Docker socket or the host\'s root folder gives whoever breaks into this service the whole server.', fix: 'Remove `privileged`, the Docker socket and host mounts. If a tool needs the socket, put a filtering socket proxy in front and mount it read-only.' },
  'compose-database-no-volume': { severity: 'medium', cwe: null, title: 'Database in Compose without a volume', why: 'The data lives inside the container. The next `docker compose up` with a new image, or a `down`, deletes it.', fix: 'Mount a named volume on the data folder and back it up off this server.', area: 'reliability' },
  // ---------- nginx ----------
  'nginx-alias-traversal': { severity: 'high', cwe: 'CWE-22', title: 'nginx alias lets visitors leave the folder', why: '`location /files` without a closing slash together with `alias /srv/files/` turns `/files../` into the parent folder, so its files can be downloaded.', fix: 'End both with a slash: `location /files/ { alias /srv/files/; }`.' },
  'nginx-old-tls': { severity: 'medium', cwe: 'CWE-326', title: 'nginx accepts old TLS versions', why: 'SSL 3, TLS 1.0 and TLS 1.1 have known weaknesses and were retired years ago.', fix: 'Use `ssl_protocols TLSv1.2 TLSv1.3;`.' },
  'nginx-header-injection': { severity: 'medium', cwe: 'CWE-93', title: 'nginx puts the decoded path into a header', why: '`$uri` is decoded, so `%0d%0a` in the address becomes a line break and an attacker can add response headers.', fix: 'Use `$request_uri` in redirects and headers.' },
  'nginx-autoindex': { severity: 'low', cwe: 'CWE-548', title: 'nginx lists folder contents', why: 'Visitors can browse every file, including the ones nobody was meant to find.', fix: 'Remove `autoindex on;`.' },
  'nginx-headers-lost': { severity: 'medium', cwe: 'CWE-693', title: 'nginx drops the security headers for part of the site', why: 'As soon as a `location` has one `add_header` of its own, it no longer gets any of those set above it. The pages under it are served without them.', fix: 'Repeat all headers in that location, put them in a file and `include` it in both places, or on nginx 1.29.3 and newer use `add_header_inherit merge;`.' },
  'nginx-cors-any': { severity: 'high', cwe: 'CWE-942', title: 'nginx lets every website read signed-in answers', why: 'The answer repeats whatever origin asked and allows cookies, so any page your user opens can read their data.', fix: 'Use a `map` with your own addresses, and send the header only for those.' },
  'nginx-open-proxy': { severity: 'high', cwe: 'CWE-918', title: 'Visitor chooses where nginx connects to', why: 'The target comes from the request, so anyone can use your server to reach your internal network or the cloud metadata service.', fix: 'Name the target yourself, or pick it from a `map` with fixed entries.' },
  'nginx-status-public': { severity: 'low', cwe: 'CWE-497', title: 'nginx status page open to everyone', why: 'It shows how busy the server is, which helps to time an attack.', fix: 'Add `allow 127.0.0.1; deny all;` to that location.' },
  'nginx-caches-private-pages': { severity: 'high', cwe: 'CWE-524', title: 'nginx cache can serve one user\'s page to another', why: 'The proxy is told to ignore the app\'s Cache-Control or Set-Cookie headers, so a page made for one signed-in person is stored and given to the next.', fix: 'Remove `Cache-Control` and `Set-Cookie` from `proxy_ignore_headers`, and add `proxy_cache_bypass` and `proxy_no_cache` for requests with a session cookie or Authorization header.' },
};

const DB_PORTS = new Set([5432, 3306, 6379, 27017, 9200, 9300, 5984, 8086, 11211, 1433, 1521, 26257, 7687, 9042, 2379, 5672, 15672, 9092]);
const ADMIN_PORTS = new Set([22, 23, 3389, 5900, 5985, 445, 2375, 2376, 6443, 10250]);
const sensitive = (p) => DB_PORTS.has(p) || ADMIN_PORTS.has(p);

const FAKE = /^$|\$\{|\$\(|\{\{|^<.*>$|^(?:x{3,}|\*{3,}|\.{3})|change[-_ ]?(?:me|it)|placeholder|example|your[-_ ]|replace|redacted|dummy|^(?:todo|tbd|none|null|true|false|~)$/i;
const DEV = /(?:^|[/._-])(?:dev|development|local|localhost|test|tests|testing|e2e|ci|docs?|examples?|samples?|testdata|demo|devcontainer|kind|minikube|override)(?=[/._-])/i;

const COMPOSE = /(?:^|\/)(?:docker-)?compose[\w.-]*\.ya?ml$/i;
const HELM_CHART = /(?:^|\/)Chart\.ya?ml$/;
const HELM_VALUES = /(?:^|\/)values[\w.-]*\.ya?ml$/;
const NGINX = /(?:^|\/)(?:nginx[\w.-]*\.conf(?:\.\w+)?|(?:nginx|sites-available|sites-enabled|conf\.d)\/[\w./-]+)$/i;
const NOT_KUBE = /(?:^|\/)(?:\.github|\.circleci|locales?|i18n|openapi|swagger|node_modules)\/|(?:pnpm-lock|openapi|swagger|mkdocs|_config)\.ya?ml$/i;

export function isDeployFile(path) {
  return /\.tf(?:vars)?$/.test(path) || NGINX.test(path) || (/\.ya?ml$/i.test(path) && !NOT_KUBE.test(path));
}

/** Files the audit reads whole. Line patterns for the same problems are not needed there. */
export const readsDeploy = (path, source) => isDeployFile(path) && (/\.tf(?:vars)?$/.test(path) || COMPOSE.test(path) || (/\.ya?ml$/i.test(path) && /^[ \t]*kind\s*:/m.test(source) && /^[ \t]*apiVersion\s*:/m.test(source)));

/** [{ check, line, severity, detail }] for a deployment file, or [] when it is something else. */
export function auditDeploy(path, source) {
  if (!isDeployFile(path) || typeof source !== 'string' || source.length > 600_000) return [];
  const out = [];
  const dev = DEV.test(path);
  // The same setting on a laptop is a habit, not a hole.
  const add = (check, line, detail, severity) => {
    const base = severity || DEPLOY_CHECKS[check].severity;
    out.push({ check, line: line || 1, severity: dev && base !== 'low' ? 'low' : base, detail: dev ? `${detail} (A development or example file: fine there, never in production.)` : detail });
  };
  if (/\.tf(?:vars)?$/.test(path)) auditTerraform(path, source, add);
  else if (NGINX.test(path)) auditNginx(source, add);
  else if (COMPOSE.test(path)) auditCompose(source, add);
  else if (HELM_CHART.test(path)) auditChart(source, add);
  else {
    if (HELM_VALUES.test(path)) auditValues(source, add);
    if (/^[ \t]*kind\s*:/m.test(source) && /^[ \t]*apiVersion\s*:/m.test(source)) auditKubernetes(source, add);
  }
  return out;
}

// ---------- Kubernetes ----------
/** One tree per `---` document, with line numbers that match the file. Helm templates have their `{{ }}` taken out first. */
function documents(source) {
  const lines = source.split(/\r?\n/).map((l) => {
    if (!l.includes('{{') || l.length > 5000) return l;
    // A line that is only template logic goes away; inside a value it becomes a word.
    const rest = l.replace(/["']?\{\{.*?\}\}["']?/g, 'HELM');
    return /^[\s-]*$/.test(rest.replaceAll('HELM', '')) ? '' : rest;
  });
  const docs = [];
  let from = 0;
  for (let i = 0; i <= lines.length; i++) {
    if (i < lines.length && !/^---\s*(?:#.*)?$/.test(lines[i])) continue;
    if (i > from) {
      const node = parseYaml(lines.slice(from, i).join('\n'), from);
      if (node?.k === 'map') docs.push(...(text(get(node, 'kind')) === 'List' ? items(get(node, 'items')) : [node]));
    }
    from = i + 1;
  }
  return docs;
}

const podSpec = (doc, kind) => {
  if (kind === 'Pod') return get(doc, 'spec');
  if (kind === 'CronJob') return get(doc, 'spec', 'jobTemplate', 'spec', 'template', 'spec');
  return get(doc, 'spec', 'template', 'spec');
};
const yes = (n) => text(n) === 'true';
const nameOf = (doc) => text(get(doc, 'metadata', 'name')) || 'this resource';

function auditKubernetes(source, add) {
  for (const doc of documents(source)) {
    const kind = text(get(doc, 'kind'));
    const at = lineOf(doc, 'kind') || doc.line;
    const label = `${kind} \`${nameOf(doc)}\``;
    if (/^(?:Deployment|StatefulSet|DaemonSet|ReplicaSet|Job|CronJob|Pod)$/.test(kind)) auditWorkload(doc, kind, at, label, add);
    if (kind === 'CronJob') {
      const policy = text(get(doc, 'spec', 'concurrencyPolicy'));
      if (!policy || policy === 'Allow') add('k8s-cronjob-overlap', lineOf(get(doc, 'spec'), 'concurrencyPolicy') || at, `${label} has ${policy ? '`concurrencyPolicy: Allow`' : 'no `concurrencyPolicy`'}.`);
    }
    const api = text(get(doc, 'apiVersion'));
    if (REMOVED.has(`${api}/${kind}`)) add('k8s-removed-api', lineOf(doc, 'apiVersion') || at, `${label} uses \`${api}\`. Kubernetes ${REMOVED.get(`${api}/${kind}`)} removed it.`);
    if (kind === 'PodDisruptionBudget') {
      const [max, min] = ['maxUnavailable', 'minAvailable'].map((k) => text(get(doc, 'spec', k)));
      if (/^0%?$/.test(max) || min === '100%') add('k8s-blocks-maintenance', lineOf(get(doc, 'spec'), max ? 'maxUnavailable' : 'minAvailable') || at, `${label} sets ${max ? `\`maxUnavailable: ${max}\`` : '`minAvailable: 100%`'}.`);
    }
    if (kind === 'Secret') auditSecret(doc, label, add);
    if (/^(?:Cluster)?Role$/.test(kind)) {
      for (const rule of items(get(doc, 'rules'))) {
        const all = (k) => items(get(rule, k)).some((x) => text(x) === '*');
        if (all('verbs') && all('resources')) { add('k8s-cluster-admin', rule.line, `${label} allows every verb on every resource.`); continue; }
        const names = (k) => items(get(rule, k)).map(text);
        const can = (...v) => names('verbs').some((x) => x === '*' || v.includes(x));
        if (get(rule, 'resourceNames')) continue;
        const what = [
          kind === 'ClusterRole' && names('resources').includes('secrets') && can('get', 'list', 'watch') && 'read every secret',
          names('resources').some((x) => /^pods\/(?:exec|attach)$/.test(x)) && can('create', 'get') && 'open a shell in pods',
          names('resources').some((x) => /^(?:cluster)?role(?:binding)?s$/.test(x)) && can('create', 'update', 'patch', 'bind', 'escalate') && 'hand out roles',
        ].filter(Boolean);
        if (what.length) add('k8s-risky-rights', rule.line, `${label} may ${what.join(' and ')}.`);
      }
    }
    if (/RoleBinding$/.test(kind)) {
      const role = text(get(doc, 'roleRef', 'name'));
      const subjects = items(get(doc, 'subjects'));
      const open = subjects.find((s) => /^system:(?:anonymous|unauthenticated)$/.test(text(get(s, 'name'))));
      if (open) add('k8s-anonymous-access', open.line, `${label} gives the role \`${role}\` to ${text(get(open, 'name'))}.`);
      const pod = subjects.find((s) => text(get(s, 'kind')) === 'ServiceAccount');
      if (role === 'cluster-admin' && pod) add('k8s-cluster-admin', lineOf(doc, 'roleRef') || at, `${label} makes the service account \`${text(get(pod, 'name'))}\` cluster admin.`);
    }
    if (kind === 'Service' && /^(?:LoadBalancer|NodePort)$/.test(text(get(doc, 'spec', 'type'))) && !/internal|private/i.test(entries(get(doc, 'metadata', 'annotations')).map((e) => `${e.key}=${text(e.value)}`).join(' '))) {
      for (const p of items(get(doc, 'spec', 'ports'))) {
        const port = Number(text(get(p, 'targetPort'))) || Number(text(get(p, 'port')));
        if (DB_PORTS.has(port) || DB_PORTS.has(Number(text(get(p, 'port'))))) add('k8s-public-database', p.line, `${label} is a ${text(get(doc, 'spec', 'type'))} on port ${text(get(p, 'port')) || port}.`);
      }
    }
    if (kind === 'Ingress' && get(doc, 'spec') && !get(doc, 'spec', 'tls') && !source.includes('{{')) {
      const notes = entries(get(doc, 'metadata', 'annotations')).map((e) => `${e.key}=${text(e.value)}`).join(' ');
      // Load balancers and tunnels that hold the certificate themselves say so in an annotation or class.
      if (!/certificate|ssl|tls|https|cert-|cloudflare|tailscale/i.test(notes) && !/alb|gce|cloudflare|tailscale|traefik-internal/i.test(text(get(doc, 'spec', 'ingressClassName')))) add('k8s-ingress-no-tls', at, `${label} has no \`tls:\` block.`);
    }
  }
}

// A bare name that is not an official image is filled in by a build tool such as Skaffold or Kustomize.
const OFFICIAL = /^(?:nginx|httpd|redis|valkey|postgres|mysql|mariadb|mongo|busybox|alpine|ubuntu|debian|node|python|golang|php|ruby|rabbitmq|traefik|caddy|memcached|elasticsearch)$/;

// apiVersion/kind that the API server no longer knows, and the release that took it out.
const REMOVED = new Map([
  ...['Deployment', 'DaemonSet', 'ReplicaSet', 'NetworkPolicy'].map((k) => [`extensions/v1beta1/${k}`, '1.16']),
  ...['Deployment', 'StatefulSet'].flatMap((k) => [[`apps/v1beta1/${k}`, '1.16'], [`apps/v1beta2/${k}`, '1.16']]),
  ['extensions/v1beta1/Ingress', '1.22'], ['networking.k8s.io/v1beta1/Ingress', '1.22'], ['rbac.authorization.k8s.io/v1beta1/ClusterRole', '1.22'],
  ['rbac.authorization.k8s.io/v1beta1/ClusterRoleBinding', '1.22'], ['apiextensions.k8s.io/v1beta1/CustomResourceDefinition', '1.22'],
  ['batch/v1beta1/CronJob', '1.25'], ['policy/v1beta1/PodDisruptionBudget', '1.25'], ['policy/v1beta1/PodSecurityPolicy', '1.25'],
  ['autoscaling/v2beta1/HorizontalPodAutoscaler', '1.25'], ['autoscaling/v2beta2/HorizontalPodAutoscaler', '1.26'],
]);

const probe = (n) => entries(n).filter((e) => /^(?:httpGet|tcpSocket|exec|grpc)$/.test(e.key)).map((e) => JSON.stringify([e.key, [...flat(e.value)]])).join();
function* flat(n) {
  if (!n) return;
  if (n.k === 'str') yield n.value;
  else if (n.k === 'seq') for (const x of n.items) yield* flat(x);
  else for (const e of entries(n)) { yield e.key; yield* flat(e.value); }
}

function auditWorkload(doc, kind, at, label, add) {
  const spec = podSpec(doc, kind);
  if (!spec) return;
  const pod = get(spec, 'securityContext');
  for (const k of ['hostNetwork', 'hostPID', 'hostIPC']) if (yes(get(spec, k))) add('k8s-privileged', lineOf(spec, k), `${label} sets \`${k}: true\`.`, k === 'hostNetwork' ? 'medium' : 'high');
  for (const v of items(get(spec, 'volumes'))) {
    const host = text(get(v, 'hostPath', 'path'));
    if (/^\/(?:$|etc\b|root\b|var\/run\/docker\.sock|run\/containerd|var\/lib\/(?:docker|kubelet))/.test(host)) add('k8s-privileged', v.line, `${label} mounts \`${host}\` from the node.`);
  }
  const containers = items(get(spec, 'containers'));
  const missing = { limit: [], probe: [], root: [] };
  for (const c of [...containers, ...items(get(spec, 'initContainers'))]) {
    const name = text(get(c, 'name')) || 'container';
    const sc = get(c, 'securityContext');
    const main = containers.includes(c);
    if (yes(get(sc, 'privileged'))) add('k8s-privileged', lineOf(sc, 'privileged'), `Container \`${name}\` in ${label} is privileged.`);
    const caps = items(get(sc, 'capabilities', 'add')).map(text).filter((x) => /^(?:CAP_)?(?:ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE|NET_ADMIN|DAC_READ_SEARCH)$/.test(x));
    if (caps.length) add('k8s-privileged', lineOf(get(sc, 'capabilities'), 'add') || c.line, `Container \`${name}\` in ${label} adds the capability ${caps.join(', ')}.`, /ALL|SYS_ADMIN|SYS_MODULE/.test(caps.join()) ? 'high' : 'medium');
    const image = text(get(c, 'image'));
    if (image && !/HELM|\$/.test(image) && (/[/:]/.test(image) || OFFICIAL.test(image)) && !image.includes('@sha256:') && !/:(?!latest$)[\w.-]+$/.test(image.split('/').pop())) add('k8s-floating-image', lineOf(c, 'image'), `Container \`${name}\` uses \`${image}\`.`);
    for (const e of items(get(c, 'env'))) {
      const key = text(get(e, 'name'));
      const value = text(get(e, 'value'));
      if (/(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY)$/i.test(key) && value.length >= 6 && !FAKE.test(value) && !value.includes('HELM') && !/^[A-Z][A-Z0-9]*_[A-Z0-9_]+$/.test(value) && !/^[/.]|^https?:/.test(value)) add('k8s-plain-secret', lineOf(e, 'value') || e.line, `\`${key}\` of container \`${name}\` has its value written here.`);
    }
    const [ready, live] = ['readinessProbe', 'livenessProbe'].map((k) => probe(get(c, k)));
    if (ready && ready === live && get(c, 'readinessProbe', 'httpGet') && Number(text(get(c, 'livenessProbe', 'failureThreshold')) || 3) <= Number(text(get(c, 'readinessProbe', 'failureThreshold')) || 3)) add('k8s-same-probes', lineOf(c, 'livenessProbe'), `Container \`${name}\` in ${label} uses one check for both probes.`);
    const uid = text(get(sc, 'runAsUser')) || text(get(pod, 'runAsUser'));
    if (!yes(get(sc, 'runAsNonRoot')) && !yes(get(pod, 'runAsNonRoot')) && !(Number(uid) > 0) && uid !== 'HELM' && main) missing.root.push(name);
    if (main && !get(c, 'resources', 'limits', 'memory') && get(c, 'resources')?.k !== 'str') missing.limit.push(name);
    if (main && !get(c, 'readinessProbe')) missing.probe.push(name);
  }
  // Settings filled in by a template cannot be read here, so a missing one proves nothing.
  if (containers.length === 0) return;
  const which = (list) => (list.length === 1 ? `Container \`${list[0]}\`` : `${list.length} containers`);
  if (missing.root.length) add('k8s-runs-as-root', at, `${which(missing.root)} in ${label} can run as root.`);
  if (missing.limit.length) add('k8s-no-memory-limit', at, `${which(missing.limit)} in ${label} ${missing.limit.length === 1 ? 'has' : 'have'} no memory limit.`);
  if (/^(?:Deployment|StatefulSet)$/.test(kind) && missing.probe.length === containers.length && containers.some((c) => items(get(c, 'ports')).length)) add('k8s-no-readiness-probe', at, `${label} serves a port but has no \`readinessProbe\`.`);
}

function auditSecret(doc, label, add) {
  if (/^kubernetes\.io\/service-account-token$/.test(text(get(doc, 'type')))) return;
  for (const field of ['data', 'stringData']) {
    for (const e of entries(get(doc, field))) {
      if (/^(?:url|uri|host|port|name|type|project|username|user|email|region|bucket|endpoint|database|db|issuer|client-?id|enable\w*|tls\.crt|ca\.crt|cert)$/i.test(e.key)) continue;
      let value = text(e.value).trim();
      if (field === 'data' && /^[A-Za-z0-9+/\s]+=*$/.test(value)) {
        const plain = Buffer.from(value, 'base64').toString('utf8');
        if (!plain.includes('\uFFFD')) value = plain.trim();
      }
      if (value.length < 6 || FAKE.test(value) || /HELM|AVP|ENC\[|vault:|ref\+|^op:\/\//.test(value)) continue;
      if (/^(?:https?:\/\/[^@]*|[\w.-]+@[\w.-]+|[\w.-]+\.(?:com|local|svc)|admin|postgres|root)$/.test(value)) continue;
      add('k8s-plain-secret', e.line, `${label} contains \`${e.key}\`${field === 'data' ? ', only base64 encoded' : ''}.`);
      return; // one per Secret says it
    }
  }
}

// ---------- Helm ----------
function auditValues(source, add) {
  const root = parseYaml(source);
  const visit = (node, trail) => {
    for (const e of entries(node)) {
      const value = text(e.value);
      if (e.value.k === 'map') visit(e.value, [...trail, e.key]);
      else if (e.value.k === 'seq') for (const x of items(e.value)) visit(x, [...trail, e.key]);
      else if (/(?:password|passwd|secretKey|secret_key|apiKey|api_key|token|jwtSecret)$/i.test(e.key) && value.length >= 5 && !FAKE.test(value) && !/^[/.]|\s|^https?:|^\d+[smhd]?$/.test(value) && !/^[A-Z][A-Z0-9_]+$/.test(value)) add('helm-default-password', e.line, `\`${[...trail, e.key].join('.')}\` has a value.`);
      if (e.key === 'privileged' && value === 'true') add('k8s-privileged', e.line, `\`${[...trail, e.key].join('.')}\` is on by default.`);
    }
  };
  visit(root, []);
}

function auditChart(source, add) {
  for (const d of items(get(parseYaml(source), 'dependencies'))) {
    const version = text(get(d, 'version'));
    const repo = text(get(d, 'repository'));
    const name = text(get(d, 'name'));
    if (/^http:\/\//.test(repo)) add('helm-loose-dependency', lineOf(d, 'repository'), `\`${name}\` is fetched over plain HTTP.`);
    else if (!version && !/^file:/.test(repo) || /^[*xX]$|^>=?\s*\d|latest/.test(version)) add('helm-loose-dependency', lineOf(d, 'version') || d.line, `\`${name}\` accepts ${version ? `\`${version}\`` : 'any version'}.`);
  }
}

// ---------- Compose ----------
const DATABASE_IMAGE = /^(?:[\w.-]+\/)*(?:postgres|postgis|mysql|mariadb|mongo|pgvector|timescaledb|clickhouse-server|cockroach|neo4j|cassandra|influxdb|couchdb|mssql|elasticsearch)(?:[:@]|$)/i;

function auditCompose(source, add) {
  for (const s of entries(get(parseYaml(source), 'services'))) {
    const svc = s.value;
    if (yes(get(svc, 'privileged'))) add('compose-privileged', lineOf(svc, 'privileged'), `Service \`${s.key}\` is privileged.`);
    if (text(get(svc, 'pid')) === 'host') add('compose-privileged', lineOf(svc, 'pid'), `Service \`${s.key}\` sees and can signal every process of the host.`);
    const mounts = items(get(svc, 'volumes'));
    for (const v of mounts) {
      const host = (v.k === 'map' ? text(get(v, 'source')) : text(v).split(':')[0]).trim();
      const readOnly = v.k === 'map' ? yes(get(v, 'read_only')) : /:ro$/.test(text(v));
      if (/docker\.sock$/.test(host)) add('compose-privileged', v.line, `Service \`${s.key}\` holds the Docker socket${readOnly ? ' (read-only does not limit what can be asked through it)' : ''}.`, 'medium');
      else if (/^\/(?:etc|root)?\/?$/.test(host) && !readOnly) add('compose-privileged', v.line, `Service \`${s.key}\` mounts \`${host}\` from the host.`);
    }
    if (DATABASE_IMAGE.test(text(get(svc, 'image'))) && !mounts.length && (get(svc, 'environment') || get(svc, 'env_file')) && !get(svc, 'depends_on') && !get(svc, 'volumes_from') && !get(svc, 'extends') && !get(svc, 'tmpfs') && !DEV.test(`/${s.key}/`)) add('compose-database-no-volume', s.line, `Service \`${s.key}\` (\`${text(get(svc, 'image'))}\`) has no \`volumes\`.`);
  }
}

// ---------- nginx ----------
function auditNginx(source, add) {
  const src = source.replace(/#[^\n]*/g, (m) => ' '.repeat(m.length));
  const lineAt = (i) => src.slice(0, i).split('\n').length;
  for (const m of src.matchAll(/\blocation\s+(?:\^~\s+)?(\/[^\s{=~]*[^/\s{])\s*\{([^{}]{0,2000})\}/g)) {
    const alias = m[2].match(/\balias\s+([^\s;]+\/)\s*;/);
    if (alias) add('nginx-alias-traversal', lineAt(m.index), `\`location ${m[1]}\` has no closing slash, \`alias ${alias[1]}\` has one.`);
  }
  for (const m of src.matchAll(/\bssl_protocols\s+([^;]+);/g)) {
    const old = m[1].match(/SSLv[23]|TLSv1(?:\.[01])?(?![\d.])/g);
    if (old) add('nginx-old-tls', lineAt(m.index), `\`ssl_protocols\` includes ${old.join(', ')}.`);
  }
  for (const m of src.matchAll(/\b(?:return\s+30\d|rewrite\s+\S+|add_header\s+\S+|proxy_set_header\s+\S+)\s+[^;\n]*\$(?:uri|document_uri)\b[^;\n]*;/g)) {
    if (/^rewrite/.test(m[0]) && !/https?:\/\//.test(m[0])) continue;
    add('nginx-header-injection', lineAt(m.index), `\`${m[0].trim().slice(0, 100)}\``);
  }
  headersLost(src, lineAt, add);
  const reflected = src.match(/\badd_header\s+["']?Access-Control-Allow-Origin["']?\s+["']?\$http_origin["']?/i);
  if (reflected && /Access-Control-Allow-Credentials["']?\s+["']?true/i.test(src) && !/if\s*\(\s*\$http_origin/.test(src)) add('nginx-cors-any', lineAt(reflected.index), '`Access-Control-Allow-Origin $http_origin` together with `Allow-Credentials true`.');
  for (const m of src.matchAll(/\bproxy_pass\s+(?:https?:\/\/)?\$(?:\{)?(arg_\w+|http_(?!host\b)\w+|cookie_\w+|query_string|args)\b/g)) add('nginx-open-proxy', lineAt(m.index), `\`proxy_pass\` uses \`$${m[1]}\` from the request.`);
  for (const m of src.matchAll(/\bstub_status\b/g)) {
    const around = src.slice(src.lastIndexOf('{', m.index), src.indexOf('}', m.index));
    const listen = src.slice(0, m.index).match(/\blisten\s+[^;]+;/g)?.pop() || '';
    if (!/\bdeny\s+all\b|auth_basic|\binternal\b/.test(around) && !/127\.0\.0\.1|unix:|localhost/.test(listen)) add('nginx-status-public', lineAt(m.index), '`stub_status` without `deny all`.');
  }
  for (const m of src.matchAll(/\bautoindex\s+on\s*;/g)) add('nginx-autoindex', lineAt(m.index), '`autoindex on;`');
  for (const m of src.matchAll(/\bproxy_ignore_headers\s+([^;]*(?:Cache-Control|Set-Cookie)[^;]*);/gi)) {
    if (/\bproxy_cache\s+(?!off)\w/.test(src) && !/proxy_no_cache|proxy_cache_bypass/.test(src)) add('nginx-caches-private-pages', lineAt(m.index), `\`proxy_ignore_headers ${m[1].trim()}\` with \`proxy_cache\` on.`);
  }
}

/** add_header is not inherited by a block that has its own. Finds blocks that lose a security header that way. */
function headersLost(src, lineAt, add) {
  const root = { at: 0, own: new Map(), kids: [], name: '' };
  const stack = [root];
  for (const m of src.matchAll(/\badd_header\s+["']?([\w-]+)["']?|\badd_header_inherit\s+merge|\binclude\s+[^;]*header[^;]*;|\{|\}/gi)) {
    const top = stack[stack.length - 1];
    if (m[0] === '{') {
      const kid = { at: m.index, own: new Map(), kids: [], name: src.slice(Math.max(0, m.index - 300), m.index).split(/[;{}]/).pop().trim() };
      top.kids.push(kid);
      stack.push(kid);
      if (stack.length > 40) return;
    } else if (m[0] === '}') { if (stack.length > 1) stack.pop(); } else if (m[1]) { if (!top.own.has(m[1].toLowerCase())) top.own.set(m[1].toLowerCase(), m.index); } else top.merged = true;
  }
  const SECURITY = /^(?:strict-transport-security|content-security-policy|x-frame-options|x-content-type-options)$/;
  const visit = (b, above) => {
    let now = above;
    if (b.own.size) {
      const lost = [...above].filter((h) => SECURITY.test(h) && !b.own.has(h));
      if (lost.length && !b.merged && /^location\b/.test(b.name)) add('nginx-headers-lost', lineAt([...b.own.values()][0]), `\`${b.name.slice(0, 60)}\` loses ${lost.join(', ')}.`);
      now = new Set(b.own.keys());
    }
    for (const k of b.kids) visit(k, now);
  };
  visit(root, new Set());
}

// ---------- Terraform ----------
/** Top-level blocks: { type, labels, body, line, at }. Strings, heredocs and comments are skipped when counting braces. */
export function hclBlocks(source) {
  const src = blankHcl(source);
  const out = [];
  const re = /^[ \t]*(resource|data|variable|module|provider|terraform|locals|output)\b((?:[ \t]+"[^"\n]*")*)[ \t]*\{/gm;
  let m;
  while ((m = re.exec(src))) {
    const end = closeBrace(src, m.index + m[0].length - 1);
    if (end < 0) break;
    const at = m.index + m[0].length;
    const header = source.slice(m.index, at);
    out.push({ type: m[1], labels: [...header.matchAll(/"([^"\n]*)"/g)].map((x) => x[1]), body: source.slice(at, end), code: src.slice(at, end), line: src.slice(0, m.index + m[0].search(/\S/)).split('\n').length });
    re.lastIndex = end;
  }
  return out;
}

/** Comments and heredoc bodies become spaces. Quoted text stays, except the braces in it. */
function blankHcl(s) {
  const out = s.split('');
  const wipe = (a, b) => { for (let k = a; k < b; k++) if (out[k] !== '\n') out[k] = ' '; };
  for (let i = 0; i < s.length;) {
    const c = s[i];
    if (c === '"') {
      let j = i + 1;
      while (j < s.length && s[j] !== '"' && s[j] !== '\n') {
        if (s[j] === '{' || s[j] === '}') out[j] = ' ';
        j += s[j] === '\\' ? 2 : 1;
      }
      i = j + 1;
    } else if (c === '#' || (c === '/' && s[i + 1] === '/')) {
      const e = s.indexOf('\n', i);
      wipe(i, e < 0 ? s.length : e);
      i = e < 0 ? s.length : e;
    } else if (c === '/' && s[i + 1] === '*') {
      const e = s.indexOf('*/', i + 2);
      wipe(i, e < 0 ? s.length : e + 2);
      i = e < 0 ? s.length : e + 2;
    } else if (c === '<' && s[i + 1] === '<') {
      const h = s.slice(i, i + 80).match(/^<<[-~]?\s*"?(\w+)"?\s*\n/);
      if (!h) { i += 2; continue; }
      const start = i + h[0].length;
      const e = s.slice(start).search(new RegExp(`^[ \\t]*${h[1]}\\b`, 'm'));
      wipe(start, e < 0 ? s.length : start + e);
      i = e < 0 ? s.length : start + e + h[1].length;
    } else i++;
  }
  return out.join('');
}

function closeBrace(s, open) {
  let depth = 0;
  for (let i = open; i < s.length; i++) {
    if (s[i] === '{') depth++;
    else if (s[i] === '}' && --depth === 0) return i;
  }
  return -1;
}

/** Value of `name = ...` in a block, or undefined. */
const attr = (b, name) => {
  const m = b.code.match(new RegExp(`(?:^|\\n|\\{)[ \\t]*${name}[ \\t]*=[ \\t]*(\\[[^\\]]{0,2000}\\]|[^\\n]*)`));
  return m ? m[1].trim().replace(/^"([^"]*)"$/, '$1') : undefined;
};
const attrLine = (b, name) => {
  const i = b.code.search(new RegExp(`(?:^|\\n|\\{)[ \\t]*${name}[ \\t]*[={]`));
  return i < 0 ? b.line : b.line + b.code.slice(0, i + 1).split('\n').length - 1;
};
const nested = (b, name) => {
  const out = [];
  for (const m of b.code.matchAll(new RegExp(`(?:^|\\n)[ \\t]*(?:dynamic[ \\t]+")?${name}"?[ \\t]*(?:=[ \\t]*)?\\{`, 'g'))) {
    const open = m.index + m[0].length - 1;
    const end = closeBrace(b.code, open);
    if (end < 0) continue;
    out.push({ ...b, code: b.code.slice(open + 1, end), body: b.body.slice(open + 1, end), line: b.line + b.code.slice(0, open).split('\n').length - 1 });
  }
  return out;
};
const ANYWHERE = /0\.0\.0\.0\/0|::\/0/;

function auditTerraform(path, source, add) {
  if (/\.tfvars$/.test(path)) {
    source.split('\n').forEach((l, i) => {
      const m = l.match(/^\s*(\w*(?:password|passwd|secret|token|api_key|private_key))\s*=\s*"([^"]{6,})"/i);
      if (m && !FAKE.test(m[2])) add('tf-secret-in-code', i + 1, `\`${m[1]}\` has its value written here.`);
    });
    return;
  }
  const blocks = hclBlocks(source);
  const deadLetters = blocks.map((b) => b.code.match(/deadLetterTargetArn[^\n]*?aws_sqs_queue\.(\w+)/)?.[1]).filter(Boolean);
  for (const b of blocks) {
    const [type = '', name = ''] = b.labels;
    const label = `\`${type}.${name}\``;
    const off = (k) => attr(b, k) === 'false';
    if (b.type === 'variable') {
      const value = attr(b, 'default');
      if (/(?:password|passwd|secret|token|api_?key|private_key)$/i.test(type) && value && value.length >= 6 && !FAKE.test(value) && /^[^\s[{]+$/.test(value) && !/^arn:|^[/.]/.test(value)) add('tf-secret-in-code', attrLine(b, 'default'), `Variable \`${type}\` has a default value.`);
      continue;
    }
    if (b.type === 'module') {
      const src = attr(b, 'source') || '';
      const git = /^git::|^git@|^github\.com|^bitbucket\.org|\.git(?:\?|$)/.test(src);
      const registry = /^(?:[\w.-]+\/)?[\w-]+\/[\w-]+\/[\w-]+(?:\/\/.*)?$/.test(src) && !src.startsWith('.');
      if (git ? !/[?&]ref=/.test(src) : registry && !attr(b, 'version')) add('tf-loose-module', attrLine(b, 'source'), `Module \`${type}\` uses \`${src}\` with no ${git ? '`ref`' : '`version`'}.`);
      continue;
    }
    if (b.type === 'terraform') {
      for (const req of nested(b, 'required_providers')) {
        for (const m of req.code.matchAll(/(?:^|\n)[ \t]*([\w-]+)[ \t]*=[ \t]*\{([^{}]*)\}/g)) if (!/\bversion\s*=/.test(m[2])) add('tf-loose-module', req.line + req.code.slice(0, m.index + 1).split('\n').length - 1, `Provider \`${m[1]}\` has no \`version\`.`);
      }
      continue;
    }
    auditPolicy(b, type, label, add);
    if (b.type !== 'resource') continue;

    // Storage
    if (/^(?:public-read|public-read-write|website|authenticated-read)$/.test(attr(b, 'acl') || '') || /^\w*(?:PUBLIC|publicRead)\w*$/i.test(attr(b, 'predefined_acl') || '')) add('tf-public-bucket', attrLine(b, attr(b, 'acl') ? 'acl' : 'predefined_acl'), `${label} is \`${attr(b, 'acl') || attr(b, 'predefined_acl')}\`.`);
    if (type === 'aws_s3_bucket_public_access_block') for (const k of ['block_public_acls', 'block_public_policy', 'ignore_public_acls', 'restrict_public_buckets']) if (off(k)) { add('tf-public-bucket', attrLine(b, k), `${label} sets \`${k} = false\`.`, 'medium'); break; }
    if (type === 'aws_s3_bucket_policy' && !/condition/i.test(b.body) && /["']?Principal["']?\s*[=:]\s*(?:["']\*["']|\{\s*["']?AWS["']?\s*[=:]\s*\[?\s*["']\*["'])/.test(b.body.replace(/\\"/g, '"')) && !/effect["']?\s*[=:]\s*["']Deny/i.test(b.body)) add('tf-public-bucket', b.line, `${label} gives access to everyone (\`Principal: *\`).`);
    if (/^google_storage_bucket_(?:iam|access)/.test(type) && /allUsers|allAuthenticatedUsers/.test(b.code)) add('tf-public-bucket', b.line, `${label} gives access to ${b.code.match(/allUsers|allAuthenticatedUsers/)[0]}.`);
    if (type === 'azurerm_storage_account' && /^true$/.test(attr(b, 'allow_nested_items_to_be_public') || attr(b, 'allow_blob_public_access') || '')) add('tf-public-bucket', b.line, `${label} allows public blobs.`, 'medium');

    // Network
    if (/^aws_(?:default_)?security_group$/.test(type)) for (const r of nested(b, 'ingress')) openPort(r, label, attr(r, 'from_port'), attr(r, 'to_port'), attr(r, 'protocol'), `${attr(r, 'cidr_blocks')}${attr(r, 'ipv6_cidr_blocks')}`, add);
    if (type === 'aws_security_group_rule' && attr(b, 'type') === 'ingress') openPort(b, label, attr(b, 'from_port'), attr(b, 'to_port'), attr(b, 'protocol'), `${attr(b, 'cidr_blocks')}${attr(b, 'ipv6_cidr_blocks')}`, add);
    if (type === 'aws_vpc_security_group_ingress_rule') openPort(b, label, attr(b, 'from_port'), attr(b, 'to_port'), attr(b, 'ip_protocol'), `${attr(b, 'cidr_ipv4')}${attr(b, 'cidr_ipv6')}`, add);
    if (type === 'google_compute_firewall' && ANYWHERE.test(attr(b, 'source_ranges') || '') && attr(b, 'direction') !== 'EGRESS') {
      for (const r of nested(b, 'allow')) {
        const ports = [...(attr(r, 'ports') || '').matchAll(/(\d+)(?:-(\d+))?/g)];
        if (!ports.length && /^(?:all|tcp)$/.test(attr(r, 'protocol') || '')) openPort(r, label, '0', '65535', 'tcp', '0.0.0.0/0', add);
        for (const p of ports) if (openPort(r, label, p[1], p[2] || p[1], 'tcp', '0.0.0.0/0', add)) break;
      }
    }
    if (type === 'azurerm_network_security_rule' && /inbound/i.test(attr(b, 'direction') || '') && /allow/i.test(attr(b, 'access') || '') && /^(?:\*|internet|any|0\.0\.0\.0\/0)$/i.test(attr(b, 'source_address_prefix') || '')) {
      const p = attr(b, 'destination_port_range') || '';
      const [from, to] = p === '*' ? ['0', '65535'] : p.split('-');
      openPort(b, label, from, to || from, 'tcp', '0.0.0.0/0', add);
    }

    // Databases
    if (attr(b, 'publicly_accessible') === 'true' && /db_|rds_|redshift|dms_|mq_/.test(type)) add('tf-public-database', attrLine(b, 'publicly_accessible'), `${label} is publicly accessible.`);
    if (type === 'google_sql_database_instance' && ANYWHERE.test(b.code) && /authorized_networks/.test(b.code)) add('tf-public-database', attrLine(b, 'authorized_networks'), `${label} accepts connections from everywhere.`);
    if (/^azurerm_\w*(?:sql|postgresql|mysql|mssql)\w*firewall_rule$/.test(type) && attr(b, 'start_ip_address') === '0.0.0.0' && attr(b, 'end_ip_address') === '255.255.255.255') add('tf-public-database', b.line, `${label} accepts connections from everywhere.`);
    if (/^aws_(?:db_instance|rds_cluster)$/.test(type)) {
      const copy = /\n[ \t]*(?:replicate_source_db|snapshot_identifier|replication_source_identifier)[ \t]*=/.test(b.code);
      const encrypted = attr(b, 'storage_encrypted');
      if (encrypted === 'false' || (encrypted === undefined && !copy && attr(b, 'engine_mode') !== 'serverless')) add('tf-unencrypted-storage', attrLine(b, 'storage_encrypted'), `${label} ${encrypted ? 'turns encryption off' : 'does not set `storage_encrypted`, and the default is off'}.`);
      const keep = attr(b, 'backup_retention_period');
      if (!copy && (keep === '0' || (keep === undefined && type === 'aws_db_instance'))) add('tf-no-backups', attrLine(b, 'backup_retention_period'), `${label} ${keep ? 'keeps backups for 0 days' : 'does not set `backup_retention_period`, and the default is 0 days'}.`);
      if (!copy && attr(b, 'deletion_protection') !== 'true' && !/^(?:var|local|each)\./.test(attr(b, 'deletion_protection') || '') && attr(b, 'skip_final_snapshot') === 'true') add('tf-easy-to-delete', attrLine(b, 'skip_final_snapshot'), `${label} has no deletion protection and skips the last snapshot.`);
    } else {
      for (const k of ['encrypted', 'storage_encrypted', 'encryption_enabled', 'at_rest_encryption_enabled', 'enable_disk_encryption']) if (off(k)) add('tf-unencrypted-storage', attrLine(b, k), `${label} sets \`${k} = false\`.`);
    }
    if (type === 'google_sql_database_instance' && !/backup_configuration/.test(b.code) && !/master_instance_name/.test(b.code)) add('tf-no-backups', b.line, `${label} has no \`backup_configuration\`.`);
    for (const r of nested(b, 'backup_configuration')) if (attr(r, 'enabled') === 'false') add('tf-no-backups', r.line, `${label} turns backups off.`);
    if (/^aws_s3_bucket$/.test(type) && attr(b, 'force_destroy') === 'true') add('tf-easy-to-delete', attrLine(b, 'force_destroy'), `${label} is deleted with everything in it (\`force_destroy = true\`).`);
    {
      const k = b.code.match(/(?:^|\n)[ \t]*(password|master_password|administrator_login_password|admin_password|root_password|user_password|auth_token|secret_string)[ \t]*=[ \t]*"([^"\n]{4,})"/);
      if (k && !FAKE.test(k[2])) add('tf-secret-in-code', attrLine(b, k[1]), `${label} has \`${k[1]}\` written here.`);
    }

    // TLS in transit
    if (/^aws_(?:lb|alb)_listener$/.test(type) && attr(b, 'protocol') === 'HTTP' && !/type\s*=\s*"redirect"/.test(b.code)) add('tf-weak-tls', attrLine(b, 'protocol'), `${label} serves plain HTTP instead of redirecting to HTTPS.`);
    if (/viewer_protocol_policy\s*=\s*"allow-all"/.test(b.code)) add('tf-weak-tls', attrLine(b, 'viewer_protocol_policy'), `${label} serves plain HTTP (\`allow-all\`).`);
    const min = b.code.match(/(?:minimum_protocol_version|min_tls_version|minimum_tls_version|minimum_version|security_policy|ssl_policy)\s*=\s*"((?:TLS|SSL)v?_?1?(?:_[01]|\.[01])?(?:_2016)?|SSLv3|1\.[01]|ELBSecurityPolicy-(?:2015-05|2016-08|TLS-1-[01][\w-]*))"/);
    if (min && !/1[._-]2|1[._-]3/.test(min[1])) add('tf-weak-tls', b.line + b.code.slice(0, min.index).split('\n').length - 1, `${label} accepts \`${min[1]}\`.`);
    if (off('transit_encryption_enabled') || (off('https_only') && /^azurerm_/.test(type)) || off('enable_https_traffic_only') || off('https_traffic_only_enabled')) add('tf-weak-tls', b.line, `${label} turns encryption in transit off.`);

    // Compute
    for (const r of nested(b, 'metadata_options')) if (attr(r, 'http_tokens') === 'optional') add('tf-metadata-v1', attrLine(r, 'http_tokens'), `${label} sets \`http_tokens = "optional"\`.`);
    if (type === 'aws_lambda_function_url' && attr(b, 'authorization_type') === 'NONE') add('tf-public-function', attrLine(b, 'authorization_type'), `${label} has \`authorization_type = "NONE"\`.`);
    if (type === 'aws_api_gateway_method' && attr(b, 'authorization') === 'NONE' && attr(b, 'http_method') !== 'OPTIONS' && attr(b, 'api_key_required') !== 'true') add('tf-public-function', attrLine(b, 'authorization'), `${label} has \`authorization = "NONE"\`.`);

    // Queues
    if (type === 'aws_sqs_queue' && !/redrive_policy|redrive_allow_policy/.test(b.code) && !/dlq|dead|failed|error/i.test(`${name} ${attr(b, 'name') || ''}`) && !deadLetters.includes(name) && !new RegExp(`aws_sqs_queue\\.${name}\\b[\\s\\S]*redrive|redrive[\\s\\S]*aws_sqs_queue\\.${name}\\b`).test(blocks.filter((x) => x.labels[0] === 'aws_sqs_queue_redrive_policy').map((x) => `${x.code} redrive`).join('\n'))) add('tf-queue-no-dead-letter', b.line, `${label} has no \`redrive_policy\`.`);
  }
}

function openPort(b, label, from, to, protocol, ranges, add) {
  if (!ANYWHERE.test(ranges)) return false;
  const all = protocol === '-1' || protocol === 'all';
  const [lo, hi] = all ? [0, 65535] : [Number(from), Number(to ?? from)];
  if (!Number.isFinite(lo) || !Number.isFinite(hi)) return false;
  const hit = [...DB_PORTS, ...ADMIN_PORTS].filter((p) => sensitive(p) && p >= lo && p <= hi);
  if (!hit.length || protocol === 'icmp') return false;
  add('tf-open-port', b.line, `${label} lets the whole internet reach ${lo === 0 && hi === 65535 ? 'every port' : lo === hi ? `port ${lo}` : `ports ${lo} to ${hi}`}.`);
  return true;
}

function auditPolicy(b, type, label, add) {
  const src = b.body.replace(/^[ \t]*(?:#|\/\/)[^\n]*/gm, '').replace(/\\"/g, '"');
  // Statements are small blocks. Looking at one at a time keeps an Action of one apart from a Resource of the next.
  const statements = [...src.matchAll(/(?:statement\s*\{|\{)((?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*)\}/g)].map((m) => ({ text: m[1], at: m.index }));
  const line = (at) => b.line + src.slice(0, at).split('\n').length - 1;
  const has = (t, key) => new RegExp(`["']?\\b${key}["']?\\s*[=:]\\s*\\[?\\s*["']\\*["']`, 'i').test(t);
  const inner = statements.flatMap((s) => {
    const deeper = [...s.text.matchAll(/\{((?:[^{}]|\{[^{}]*\})*)\}/g)].filter((m) => /Effect|actions?\s*[=:]/i.test(m[1])).map((m) => ({ text: m[1], at: s.at + m.index }));
    return deeper.length ? deeper : [s];
  });
  for (const s of inner) {
    if (/effect["']?\s*[=:]\s*["']?Deny/i.test(s.text)) continue;
    if (has(s.text, 'actions?') && has(s.text, 'resources?')) { add('tf-iam-wildcard', line(s.at), `${label} allows every action on every resource.`); break; }
  }
  if (/^aws_iam_(?:role|user|group|policy)?_?policy_attachment$/.test(type) && /policy\/AdministratorAccess"/.test(src)) add('tf-iam-wildcard', attrLine(b, 'policy_arn'), `${label} attaches AdministratorAccess.`, 'medium');
  if (/^google_(?:project|organization|folder)_iam/.test(type) && /"roles\/(?:owner|editor)"/.test(src)) add('tf-iam-wildcard', attrLine(b, 'role'), `${label} gives ${src.match(/roles\/(?:owner|editor)/)[0]}.`, 'medium');
  if (/^google_cloud_run\w*_iam|^google_cloudfunctions\w*_iam/.test(type) && /allUsers/.test(src)) add('tf-public-function', b.line, `${label} lets everyone call the service.`);
  const trust = /sts:AssumeRole/i.test(src);
  if (!trust) return;
  if (/["']?AWS["']?\s*[=:]\s*\[?\s*["']\*["']|["']?Principal["']?\s*[=:]\s*["']\*["']/.test(src) && !/Condition|condition\s*\{/.test(src)) add('tf-assume-role-anyone', b.line, `${label} can be used by any AWS account.`);
  if (/token\.actions\.githubusercontent\.com/.test(src) && /AssumeRoleWithWebIdentity/.test(src)) {
    if (!/githubusercontent\.com:sub/.test(src)) add('tf-assume-role-anyone', b.line, `${label} trusts GitHub Actions without saying which repository, so a workflow in any repository can use it.`);
    else if (/["']repo:\*|["']\*["']/.test(src.slice(src.search(/githubusercontent\.com:sub/)).slice(0, 200))) add('tf-assume-role-anyone', b.line, `${label} trusts GitHub Actions of any repository (\`repo:*\`).`);
  }
}
