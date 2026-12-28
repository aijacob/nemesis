// CI/CD, container and infrastructure-as-code risks.
export default [
  // ---------- GitHub Actions ----------
  // Line patterns for workflows the YAML reader cannot parse. Every other workflow goes through src/audit/workflow.js.
  {
    id: 'NMS-CI-001', pipeline: true, title: 'Untrusted GitHub context interpolated into a run step (script injection)', severity: 'critical', cwe: 'CWE-78', owasp: 'A03', langs: ['yaml'],
    pattern: /\$\{\{\s*github\.(?:event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label)|comment\.body|review\.body|review_comment\.body|head_commit\.(?:message|author\.(?:name|email))|commits\[\d*\]\.message|discussion\.(?:title|body)|pages\[\d*\]\.page_name)|head_ref)\s*\}\}/,
    fileFilter: /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/,
    confidence: 0.85,
  },
  {
    id: 'NMS-CI-002', pipeline: true, title: 'pull_request_target checks out untrusted PR code', severity: 'critical', cwe: 'CWE-829', owasp: 'A08', langs: ['yaml'],
    pattern: /ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}/,
    requiresFile: /pull_request_target/,
    fileFilter: /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/,
    confidence: 0.75,
  },
  {
    id: 'NMS-CI-003', pipeline: true, title: 'Third-party action not pinned to a commit SHA', severity: 'low', cwe: 'CWE-829', owasp: 'A08', langs: ['yaml'],
    pattern: /uses:\s*(?!actions\/|github\/|\.\/|docker:\/\/)[\w.-]+\/[\w./-]+@(?![0-9a-f]{40}\b)[\w.-]+/,
    fileFilter: /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/,
    confidence: 0.6,
  },
  {
    id: 'NMS-CI-004', pipeline: true, title: 'Workflow grants write-all permissions', severity: 'medium', cwe: 'CWE-250', owasp: 'A01', langs: ['yaml'],
    pattern: /permissions:\s*write-all/,
    fileFilter: /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/,
    confidence: 0.8,
  },
  // ---------- Containers ----------
  {
    id: 'NMS-IAC-001', title: 'Container runs as root (no USER instruction)', severity: 'low', cwe: 'CWE-250', owasp: 'A05', langs: ['docker'],
    pattern: /^\s*FROM\s+/i,
    requiresFileNot: /^\s*USER\s+(?!root\b|0\b)/im,
    once: true,
    confidence: 0.5,
  },
  {
    id: 'NMS-IAC-002', title: 'Remote script piped to a shell during build', severity: 'medium', cwe: 'CWE-494', owasp: 'A08', langs: ['docker', 'shell', 'yaml', 'make'],
    pattern: /(?:curl|wget)\s[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/,
    confidence: 0.5,
  },
  {
    id: 'NMS-IAC-003', title: 'Secret passed through ENV or ARG in a Dockerfile', severity: 'medium', cwe: 'CWE-538', owasp: 'A05', langs: ['docker'],
    pattern: /^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*(?:\s*=\s*|\s+)\S+/i,
    confidence: 0.6,
  },
  {
    id: 'NMS-IAC-004', title: 'Base image uses the latest tag', severity: 'info', cwe: 'CWE-1104', owasp: 'A06', langs: ['docker'],
    pattern: /^\s*FROM\s+[^\s:@]+(?::latest)?\s*(?:AS\s+\w+)?\s*$/i,
    notIf: /FROM\s+scratch/i,
    confidence: 0.5,
  },
  {
    id: 'NMS-IAC-005', deploy: true, title: 'Privileged container or host namespace', severity: 'high', cwe: 'CWE-250', owasp: 'A05', langs: ['yaml'],
    pattern: /privileged:\s*true|hostNetwork:\s*true|hostPID:\s*true|allowPrivilegeEscalation:\s*true|\/var\/run\/docker\.sock/,
    confidence: 0.7,
  },
  // ---------- Terraform / cloud ----------
  {
    id: 'NMS-IAC-010', deploy: true, title: 'Storage bucket or resource open to the public', severity: 'high', cwe: 'CWE-732', owasp: 'A01', langs: ['terraform', 'yaml', 'json'],
    pattern: /acl\s*=\s*["']public-read(?:-write)?["']|block_public_acls\s*=\s*false|"Principal"\s*:\s*"\*"|allUsers|allAuthenticatedUsers/,
    confidence: 0.6,
  },
  {
    id: 'NMS-IAC-011', deploy: true, title: 'Security group open to the internet on a sensitive port', severity: 'high', cwe: 'CWE-284', owasp: 'A05', langs: ['terraform'],
    pattern: /cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0\/0"\s*\]/,
    requiresNear: { re: /from_port\s*=\s*(?:22|3389|3306|5432|6379|27017|9200|11211)\b/, lines: 8 },
    confidence: 0.7,
  },
  {
    id: 'NMS-IAC-012', deploy: true, title: 'Encryption at rest disabled', severity: 'medium', cwe: 'CWE-311', owasp: 'A02', langs: ['terraform'],
    pattern: /(?:encrypted|storage_encrypted|encryption_enabled|enable_encryption)\s*=\s*false/,
    confidence: 0.7,
  },
  {
    id: 'NMS-IAC-013', deploy: true, title: 'IAM policy allows all actions on all resources', severity: 'high', cwe: 'CWE-269', owasp: 'A01', langs: ['terraform', 'json', 'yaml'],
    pattern: /"Action"\s*:\s*"\*"|actions\s*=\s*\[\s*"\*"\s*\]/,
    requiresNear: { re: /"Resource"\s*:\s*"\*"|resources\s*=\s*\[\s*"\*"\s*\]/, lines: 6 },
    confidence: 0.7,
  },
];
