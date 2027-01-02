// Rules answered by reading a file as a structure instead of matching lines. The checks live in src/audit/.
import { WORKFLOW_CHECKS, DEPENDABOT_CHECKS } from '../../audit/workflow.js';
import { WORKSPACE_CHECKS } from '../../audit/workspace.js';
import { DEPLOY_CHECKS } from '../../audit/deploy.js';
import { RUNTIME_CHECKS } from '../../audit/runtime.js';
import { MIGRATION_CHECKS } from '../../audit/migrations.js';
import { BOUNDARY_CHECKS } from '../../audit/boundary.js';

// Ids are part of people's suppressions, so they are written out and never renumbered.
const CI = {
  'script-injection': '001', 'untrusted-checkout': '002', 'unpinned-action': '003', 'write-all': '004',
  'env-file-injection': '005', 'cache-in-release': '006', 'credentials-in-artifact': '007', 'all-secrets-exposed': '008',
  'secrets-inherit': '009', 'spoofable-bot-check': '010', 'insecure-commands': '011', 'container-password': '012',
  'self-hosted-pr': '013', 'hijacked-action': '014', 'no-permissions': '015', 'long-lived-publish-token': '016',
  'always-true-condition': '017', 'bypassable-contains': '018',
  'agent-open-to-all': '020', 'agent-no-guardrails': '021', 'agent-untrusted-prompt': '022', 'agent-output-executed': '023',
  'dependabot-runs-code': '030', 'dependabot-no-cooldown': '031',
};
const AGT = {
  'worm-file': '001', 'auto-run-payload': '002', 'task-on-open': '003', 'agent-hook': '004', 'agent-api-redirect': '005',
  'agent-approvals-off': '006', 'agent-shell-allowed': '007', 'mcp-auto-enabled': '008', 'mcp-shell-launcher': '009',
  'devcontainer-host-command': '010', 'install-script-payload': '011', 'preinstall-script': '012', 'mcp-attack-tools': '013', 'mcp-open-to-network': '014',
  'hidden-text': '020', 'hidden-instruction': '021', 'agent-exfil-instruction': '022', 'agent-remote-instruction': '023',
  'link-to-agent-config': '030',
};
const WEB = {
  'secret-follows-address': '081', 'open-first-setup': '082', 'two-factor-replaced-early': '083', 'private-peer-is-proxy': '084',
  'inbound-email-unverified': '085', 'api-key-never-ends': '086', 'webhook-answered-first': '087',
};

const IAC = {
  'k8s-privileged': '005', 'k8s-runs-as-root': '020', 'k8s-plain-secret': '021', 'k8s-cluster-admin': '022', 'k8s-anonymous-access': '023',
  'k8s-public-database': '024', 'k8s-ingress-no-tls': '025', 'k8s-floating-image': '026', 'k8s-no-memory-limit': '027',
  'k8s-no-readiness-probe': '028', 'k8s-cronjob-overlap': '029', 'helm-default-password': '030', 'helm-loose-dependency': '031',
  'tf-public-bucket': '010', 'tf-open-port': '011', 'tf-public-database': '032', 'tf-unencrypted-storage': '012', 'tf-weak-tls': '033',
  'tf-iam-wildcard': '013', 'tf-assume-role-anyone': '034', 'tf-secret-in-code': '035', 'tf-public-function': '036', 'tf-metadata-v1': '037',
  'tf-no-backups': '038', 'tf-easy-to-delete': '039', 'tf-loose-module': '040', 'tf-queue-no-dead-letter': '041', 'compose-privileged': '005',
  'compose-database-no-volume': '042', 'nginx-alias-traversal': '043', 'nginx-old-tls': '044', 'nginx-header-injection': '045',
  'nginx-autoindex': '046', 'nginx-caches-private-pages': '047',
  'k8s-risky-rights': '048', 'k8s-same-probes': '049', 'k8s-blocks-maintenance': '050', 'k8s-removed-api': '051', 'nginx-headers-lost': '052',
  'nginx-cors-any': '053', 'nginx-open-proxy': '054', 'nginx-status-public': '055',
};
const RUN = {
  'lost-update': '001', 'shared-request-state': '002', 'writes-not-atomic': '003', 'lock-no-expiry': '004', 'lock-released-by-anyone': '005',
  'webhook-replay': '006', 'webhook-no-replay-window': '007', 'retry-charges-twice': '008', 'payment-no-idempotency-key': '009',
  'queue-poison-loop': '010', 'queue-failures-unseen': '011', 'call-no-timeout': '012', 'server-no-timeout': '013', 'retry-no-backoff': '014',
  'retry-forever': '015', 'call-in-transaction': '016', 'event-loop-blocked': '017', 'client-per-request': '018', 'memory-grows': '019',
  'session-in-memory': '020', 'stream-no-cleanup': '021', 'effect-no-cleanup': '022', 'body-no-limit': '023', 'unbounded-query': '024',
  'query-in-loop': '025', 'unbounded-fan-out': '026', 'fast-polling': '027', 'private-page-cached': '028', 'websocket-no-auth': '029',
  'websocket-no-origin-check': '030', 'websocket-no-size-limit': '031', 'cron-endpoint-open': '032', 'sms-no-rate-limit': '033',
  'auth-bypass-switch': '034', 'oauth-no-state': '035', 'oauth-no-pkce': '036', 'jwt-algorithm-not-pinned': '037', 'clock-tolerance-wide': '038',
  'proxy-trusted-blindly': '039', 'grpc-no-tls': '040', 'schema-auto-sync': '041', 'schema-push-on-deploy': '042', 'internals-exposed': '043',
  'write-never-runs': '044', 'write-error-ignored': '045', 'error-swallowed': '046', 'crash-ignored': '047', 'redirect-in-try': '048',
  'task-may-vanish': '049', 'cache-never-expires': '050', 'message-from-anywhere': '051', 'get-changes-data': '052', 'dev-server-in-production': '053',
  'browser-sets-balance': '054',
};

const MIG = {
  'migration-loses-data': '001', 'migration-breaks-running-app': '002', 'migration-fails-on-existing-rows': '003', 'migration-locks-table': '004',
  'migration-concurrent-in-transaction': '005',
};

/** check name -> { ruleId, title, cwe, owasp, why, fix } */
export const AUDITS = {};
const add = (checks, ids, prefix, langs, { owasp, confidence = 0.85 } = {}) => {
  for (const [name, c] of Object.entries(checks)) {
    if (!ids[name]) throw new Error(`no rule id for the ${name} check`);
    AUDITS[name] = { id: `${prefix}-${ids[name]}`, langs, audit: true, title: c.title, severity: c.severity, cwe: c.cwe, owasp: owasp || c.owasp || (/agent|hidden/.test(name) ? 'LLM01' : 'A08'), confidence: c.confidence || confidence, why: c.why, fix: c.fix };
  }
};
add({ ...WORKFLOW_CHECKS, ...DEPENDABOT_CHECKS }, CI, 'NMS-CI', ['yaml']);
add(WORKSPACE_CHECKS, AGT, 'NMS-AGT', ['json', 'toml', 'markdown']);
const { 'base-image-ended': image, ...boundary } = BOUNDARY_CHECKS;
add(boundary, WEB, 'NMS-WEB', ['js', 'ts', 'py', 'php', 'go', 'rb', 'java', 'kotlin', 'cs', 'sql']);
add({ 'base-image-ended': image }, { 'base-image-ended': '060' }, 'NMS-IAC', ['docker', 'yaml']);

add(DEPLOY_CHECKS, IAC, 'NMS-IAC', ['yaml', 'terraform', 'ini'], { owasp: 'A05' });
add(RUNTIME_CHECKS, RUN, 'NMS-RUN', ['js', 'ts', 'py', 'go', 'php', 'json', 'docker'], { owasp: 'A04', confidence: 0.7 });
add(MIGRATION_CHECKS, MIG, 'NMS-MIG', ['sql'], { owasp: 'A04' });

// These exist as line patterns too (the fallback for files that cannot be read as a structure).
export default Object.values(AUDITS).filter((r) => !/^NMS-(?:CI-00[1-4]|IAC-0(?:05|1[0-3]))$/.test(r.id));
