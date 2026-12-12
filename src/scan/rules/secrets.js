// Hardcoded secrets. Matches are redacted before they are stored or sent anywhere.
const ANY = ['*'];
const notExample = /(example|sample|dummy|placeholder|your[_-]?|changeme|xxxx|<[^>]+>|\$\{|process\.env|os\.environ|getenv|ENV\[)/i;

export default [
  { id: 'NMS-SEC-001', title: 'AWS access key ID', severity: 'high', cwe: 'CWE-798', langs: ANY, pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/, confidence: 0.9, secret: true },
  { id: 'NMS-SEC-002', title: 'GitHub token', severity: 'critical', cwe: 'CWE-798', langs: ANY, pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b/, confidence: 0.95, secret: true },
  { id: 'NMS-SEC-003', title: 'Anthropic API key', severity: 'critical', cwe: 'CWE-798', langs: ANY, pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/, confidence: 0.95, secret: true },
  { id: 'NMS-SEC-004', title: 'OpenAI API key', severity: 'critical', cwe: 'CWE-798', langs: ANY, pattern: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}\b|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/, confidence: 0.95, secret: true },
  { id: 'NMS-SEC-005', title: 'Google API key', severity: 'high', cwe: 'CWE-798', langs: ANY, pattern: /\bAIza[0-9A-Za-z_-]{35}\b/, confidence: 0.85, secret: true },
  { id: 'NMS-SEC-006', title: 'Slack token or webhook', severity: 'high', cwe: 'CWE-798', langs: ANY, pattern: /\bxox[abposr]-[A-Za-z0-9-]{10,}\b|hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/, confidence: 0.9, secret: true },
  { id: 'NMS-SEC-007', title: 'Stripe live secret key', severity: 'critical', cwe: 'CWE-798', langs: ANY, pattern: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/, confidence: 0.95, secret: true },
  { id: 'NMS-SEC-008', title: 'Private key in source', severity: 'critical', cwe: 'CWE-321', langs: ANY, pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY/, confidence: 0.9, secret: true, notIf: /BEGIN[^-]*PRIVATE KEY-----\s*(?:\.\.\.|<|\$|"\s*\+)/ },
  { id: 'NMS-SEC-009', title: 'npm, Hugging Face or SendGrid token', severity: 'high', cwe: 'CWE-798', langs: ANY, pattern: /\bnpm_[A-Za-z0-9]{36}\b|\bhf_[A-Za-z0-9]{34,}\b|\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/, confidence: 0.9, secret: true },
  { id: 'NMS-SEC-010', title: 'Database URL with embedded password', severity: 'high', cwe: 'CWE-798', langs: ANY, pattern: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s/"']+:[^@\s"']{3,}@/, notIf: /(:\/\/[^:]+:(?:password|pass|\$\{|\*+|<)|localhost|127\.0\.0\.1|example)/i, confidence: 0.75, secret: true },
  {
    id: 'NMS-SEC-011', title: 'Hardcoded password or credential', severity: 'high', cwe: 'CWE-798', langs: ANY,
    pattern: /(?:^|[^A-Za-z])(?:pass(?:word|wd)?|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)["']?\s*[:=]\s*["'][^"'\s]{8,}["']/i,
    notIf: notExample, confidence: 0.55, secret: true, entropy: 3.2,
  },
  { id: 'NMS-SEC-012', title: 'JSON Web Token in source', severity: 'medium', cwe: 'CWE-798', langs: ANY, pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, confidence: 0.6, secret: true },
  {
    id: 'NMS-SEC-013', title: 'Secret committed in a .env file', severity: 'high', cwe: 'CWE-540', langs: ['env'],
    pattern: /^\s*[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASS|PWD)[A-Z0-9_]*\s*=\s*["']?[^"'\s#]{8,}/,
    notIf: notExample, confidence: 0.7, secret: true, fileFilter: /(^|\/)\.env(\.(?!example|sample|template|dist)[^/]+)?$/,
  },
];
