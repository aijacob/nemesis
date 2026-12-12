# Detection rules

Generated from `src/scan/rules/`. Run `nemesis rules` for the live list.

Every pattern match is a **candidate**. With a model connected, each one is verified (and high or critical ones refuted by an independent session) before it is reported as confirmed.

## Secrets

| ID | Severity | Rule | CWE | OWASP | Languages |
|---|---|---|---|---|---|
| NMS-SEC-001 | high | AWS access key ID | CWE-798 |  | * |
| NMS-SEC-002 | critical | GitHub token | CWE-798 |  | * |
| NMS-SEC-003 | critical | Anthropic API key | CWE-798 |  | * |
| NMS-SEC-004 | critical | OpenAI API key | CWE-798 |  | * |
| NMS-SEC-005 | high | Google API key | CWE-798 |  | * |
| NMS-SEC-006 | high | Slack token or webhook | CWE-798 |  | * |
| NMS-SEC-007 | critical | Stripe live secret key | CWE-798 |  | * |
| NMS-SEC-008 | critical | Private key in source | CWE-321 |  | * |
| NMS-SEC-009 | high | npm, Hugging Face or SendGrid token | CWE-798 |  | * |
| NMS-SEC-010 | high | Database URL with embedded password | CWE-798 |  | * |
| NMS-SEC-011 | high | Hardcoded password or credential | CWE-798 |  | * |
| NMS-SEC-012 | medium | JSON Web Token in source | CWE-798 |  | * |
| NMS-SEC-013 | high | Secret committed in a .env file | CWE-540 |  | env |

## Injection

| ID | Severity | Rule | CWE | OWASP | Languages |
|---|---|---|---|---|---|
| NMS-INJ-001 | high | SQL query built with string concatenation or interpolation | CWE-89 | A03 | js, ts |
| NMS-INJ-002 | high | SQL query built with string formatting | CWE-89 | A03 | py |
| NMS-INJ-003 | high | SQL query with user input concatenated | CWE-89 | A03 | php |
| NMS-INJ-004 | high | SQL built with string concatenation | CWE-89 | A03 | java, kotlin, cs, go |
| NMS-INJ-005 | high | Ruby SQL with interpolation | CWE-89 | A03 | rb |
| NMS-INJ-006 | high | NoSQL query takes a request object directly | CWE-943 | A03 | js, ts |
| NMS-INJ-007 | high | MongoDB $where with dynamic code | CWE-943 | A03 | js, ts, py |
| NMS-INJ-010 | critical | Shell command built from dynamic input | CWE-78 | A03 | js, ts |
| NMS-INJ-011 | high | spawn or execFile with shell: true | CWE-78 | A03 | js, ts |
| NMS-INJ-012 | critical | Python shell command with dynamic input | CWE-78 | A03 | py |
| NMS-INJ-013 | critical | PHP command execution with variable input | CWE-78 | A03 | php |
| NMS-INJ-014 | critical | Command execution with concatenated input | CWE-78 | A03 | java, kotlin, go, rb, cs |
| NMS-INJ-020 | critical | eval or Function constructor on dynamic input | CWE-95 | A03 | js, ts |
| NMS-INJ-021 | high | vm module runs dynamic code | CWE-95 | A03 | js, ts |
| NMS-INJ-022 | critical | Python eval/exec on dynamic input | CWE-95 | A03 | py |
| NMS-INJ-023 | critical | PHP eval, assert or preg_replace /e | CWE-95 | A03 | php |
| NMS-INJ-024 | high | Ruby eval/send/constantize on input | CWE-95 | A03 | rb |
| NMS-INJ-030 | high | File path built from request input | CWE-22 | A01 | js, ts |
| NMS-INJ-031 | high | File opened with request input | CWE-22 | A01 | py |
| NMS-INJ-032 | critical | PHP file include or read with user input | CWE-98 | A01 | php |
| NMS-INJ-033 | high | Archive extraction without path checks (zip slip) | CWE-22 | A01 | py, java, go, js, ts |
| NMS-INJ-040 | critical | Server-side template rendered from user string | CWE-1336 | A03 | py |
| NMS-INJ-041 | high | Template compiled from dynamic input | CWE-1336 | A03 | js, ts |
| NMS-INJ-050 | high | LDAP filter built from input | CWE-90 | A03 | * |
| NMS-INJ-051 | high | XPath query built from input | CWE-643 | A03 | * |
| NMS-INJ-052 | medium | Response header set from request input (CRLF / header injection) | CWE-113 | A03 | js, ts, py, php |
| NMS-INJ-060 | medium | Log4j-style lookup pattern in logged input | CWE-117 | A09 | java, kotlin |

## Web

| ID | Severity | Rule | CWE | OWASP | Languages |
|---|---|---|---|---|---|
| NMS-WEB-001 | high | HTML sink assigned dynamic content (DOM XSS) | CWE-79 | A03 | js, ts, html |
| NMS-WEB-002 | high | React dangerouslySetInnerHTML without sanitizer | CWE-79 | A03 | js, ts |
| NMS-WEB-003 | medium | Vue v-html or Angular bypassSecurityTrust | CWE-79 | A03 | js, ts, html |
| NMS-WEB-004 | high | Request input echoed into the response | CWE-79 | A03 | js, ts |
| NMS-WEB-005 | high | Unescaped output of request data | CWE-79 | A03 | php |
| NMS-WEB-006 | medium | Autoescape disabled or \|safe on user data | CWE-79 | A03 | py, html |
| NMS-WEB-007 | medium | Unescaped template output (raw / <%- / {{{ ) | CWE-79 | A03 | * |
| NMS-WEB-010 | high | Outbound request to a URL from user input (SSRF) | CWE-918 | A10 | js, ts |
| NMS-WEB-011 | high | Outbound request to a URL from user input (SSRF) | CWE-918 | A10 | py |
| NMS-WEB-012 | high | Outbound request to user-supplied URL (SSRF) | CWE-918 | A10 | php, go, java, rb |
| NMS-WEB-020 | medium | Redirect to a URL from user input | CWE-601 | A01 | js, ts, py, php, rb |
| NMS-WEB-030 | high | CORS allows any origin with credentials | CWE-942 | A05 | * |
| NMS-WEB-031 | medium | CSRF protection disabled | CWE-352 | A01 | * |
| NMS-WEB-032 | medium | Session cookie without Secure/HttpOnly | CWE-614 | A05 | * |
| NMS-WEB-040 | critical | JWT decoded without signature verification | CWE-347 | A07 | * |
| NMS-WEB-041 | high | JWT signed with a hardcoded or weak secret | CWE-798 | A07 | js, ts, py |
| NMS-WEB-042 | medium | Password compared with == (timing / plaintext storage) | CWE-256 | A07 | * |
| NMS-WEB-050 | critical | Unsafe deserialization | CWE-502 | A08 | py |
| NMS-WEB-051 | critical | Unsafe deserialization | CWE-502 | A08 | java, kotlin, cs, php, rb, js, ts |
| NMS-WEB-052 | high | XML parser with external entities enabled (XXE) | CWE-611 | A05 | * |
| NMS-WEB-060 | medium | Debug mode enabled | CWE-489 | A05 | py, js, ts, php, env |
| NMS-WEB-061 | high | TLS certificate verification disabled | CWE-295 | A02 | * |
| NMS-WEB-062 | medium | Mass assignment from request body | CWE-915 | A08 | js, ts, rb, py |
| NMS-WEB-063 | high | Prototype pollution via unsafe merge | CWE-1321 | A08 | js, ts |
| NMS-WEB-064 | medium | Regular expression built from user input (ReDoS) | CWE-1333 | A05 | js, ts, py |
| NMS-WEB-065 | low | Express app without helmet or rate limiting on auth route | CWE-307 | A07 | js, ts |
| NMS-WEB-066 | medium | Missing authorization check on admin route | CWE-862 | A01 | js, ts |

## Crypto

| ID | Severity | Rule | CWE | OWASP | Languages |
|---|---|---|---|---|---|
| NMS-CRY-001 | medium | Weak hash used for passwords or signatures (MD5/SHA-1) | CWE-327 | A02 | * |
| NMS-CRY-002 | high | Broken cipher or ECB mode | CWE-327 | A02 | * |
| NMS-CRY-003 | high | Static or zero initialization vector | CWE-329 | A02 | * |
| NMS-CRY-004 | medium | Insecure randomness for security-sensitive value | CWE-338 | A02 | js, ts, py, java, php, go, rb |
| NMS-CRY-005 | high | Password hashed without a slow KDF | CWE-916 | A02 | * |
| NMS-CRY-006 | medium | RSA key shorter than 2048 bits | CWE-326 | A02 | * |
| NMS-CRY-007 | low | bcrypt cost factor below 10 | CWE-916 | A02 | js, ts, py |

## Ai

| ID | Severity | Rule | CWE | OWASP | Languages |
|---|---|---|---|---|---|
| NMS-AI-001 | high | User input interpolated into a system prompt | CWE-1427 | LLM01 | py, js, ts |
| NMS-AI-002 | medium | Retrieved or fetched content passed to the model without isolation (indirect prompt injection) | CWE-1427 | LLM01 | py, js, ts |
| NMS-AI-010 | high | Secrets or credentials placed in a prompt | CWE-200 | LLM02 | py, js, ts |
| NMS-AI-011 | critical | Provider API key exposed to the browser | CWE-522 | LLM02 | js, ts |
| NMS-AI-012 | low | Full prompts or completions written to logs | CWE-532 | LLM02 | py, js, ts |
| NMS-AI-020 | critical | Model output executed as code or shell | CWE-94 | LLM05 | py, js, ts |
| NMS-AI-021 | high | Model output used in a SQL query | CWE-89 | LLM05 | py, js, ts |
| NMS-AI-022 | high | Model output rendered as HTML without sanitizing | CWE-79 | LLM05 | js, ts |
| NMS-AI-030 | high | Agent tool runs arbitrary shell commands | CWE-78 | LLM06 | py, js, ts |
| NMS-AI-031 | medium | Agent tool approvals or human confirmation disabled | CWE-862 | LLM06 | py, js, ts, json, yaml |
| NMS-AI-040 | critical | MCP tool executes shell commands from tool arguments | CWE-78 | LLM06 | py, js, ts |
| NMS-AI-041 | high | MCP tool reads or writes arbitrary file paths | CWE-22 | LLM06 | py, js, ts |
| NMS-AI-042 | critical | Hidden instructions in a tool description (tool poisoning) | CWE-1427 | LLM01 | py, js, ts, json, yaml, markdown |
| NMS-AI-043 | high | Invisible Unicode characters (tag block or bidi) that can hide instructions | CWE-1427 | LLM01 | * |
| NMS-AI-050 | high | Remote code allowed when loading a model | CWE-494 | LLM03 | py |
| NMS-AI-051 | high | Pickle-based model file loaded (code execution on load) | CWE-502 | LLM03 | py |
| NMS-AI-052 | low | Model downloaded without a pinned revision | CWE-494 | LLM03 | py |
| NMS-AI-060 | low | LLM call without max tokens limit | CWE-770 | LLM10 | py, js, ts |
| NMS-AI-070 | medium | Credentials or internal URLs inside a system prompt | CWE-200 | LLM07 | py, js, ts, markdown, yaml, json |

## Ci

| ID | Severity | Rule | CWE | OWASP | Languages |
|---|---|---|---|---|---|
| NMS-CI-001 | critical | Untrusted GitHub context interpolated into a run step (script injection) | CWE-78 | A03 | yaml |
| NMS-CI-002 | critical | pull_request_target checks out untrusted PR code | CWE-829 | A08 | yaml |
| NMS-CI-003 | low | Third-party action not pinned to a commit SHA | CWE-829 | A08 | yaml |
| NMS-CI-004 | medium | Workflow grants write-all permissions | CWE-250 | A01 | yaml |

## Infrastructure

| ID | Severity | Rule | CWE | OWASP | Languages |
|---|---|---|---|---|---|
| NMS-IAC-001 | low | Container runs as root (no USER instruction) | CWE-250 | A05 | docker |
| NMS-IAC-002 | medium | Remote script piped to a shell during build | CWE-494 | A08 | docker, shell, yaml, make |
| NMS-IAC-003 | medium | Secret passed through ENV or ARG in a Dockerfile | CWE-538 | A05 | docker |
| NMS-IAC-004 | info | Base image uses the latest tag | CWE-1104 | A06 | docker |
| NMS-IAC-005 | high | Privileged container or host namespace | CWE-250 | A05 | yaml |
| NMS-IAC-010 | high | Storage bucket or resource open to the public | CWE-732 | A01 | terraform, yaml, json |
| NMS-IAC-011 | high | Security group open to the internet on a sensitive port | CWE-284 | A05 | terraform |
| NMS-IAC-012 | medium | Encryption at rest disabled | CWE-311 | A02 | terraform |
| NMS-IAC-013 | high | IAM policy allows all actions on all resources | CWE-269 | A01 | terraform, json, yaml |

## Dependency checks

| ID | Check |
|---|---|
| NMS-DEP-001 | Known vulnerability (OSV.dev) |
| NMS-DEP-002 | Malicious package (OSV MAL- advisory) |
| NMS-DEP-003 | Typosquat of a popular package |
| NMS-DEP-004 | Package does not exist in the registry (hallucinated) |
| NMS-DEP-005 | Package first published under 30 days ago |
| NMS-DEP-006 | License risk |
| NMS-DEP-007 | Installed from outside the registry |

## MCP config checks

| ID | Check |
|---|---|
| NMS-MCP-001 | Server launched unpinned through npx, uvx, bunx or pipx |
| NMS-MCP-002 | Container privileged or with the Docker socket |
| NMS-MCP-003 | Container image not pinned by digest |
| NMS-MCP-004 | Plaintext secret in env |
| NMS-MCP-005 | Remote server over plain HTTP |
| NMS-MCP-006 | Filesystem server rooted at / or the home folder |
| NMS-MCP-007 | Hardcoded credential in headers |
| NMS-MCP-008 | Tool calls auto-approved |
