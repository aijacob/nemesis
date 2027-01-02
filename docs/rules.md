# Detection rules

239 rules. Generated from `src/scan/rules/` and `src/audit/` by `npm run docs`; do not edit by hand. Run `nemesis rules` for the list in your version.

Every match is a **candidate**. With a model connected, each one is verified (and high or critical ones challenged by an independent session) before it is reported as confirmed.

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
| NMS-SEC-101 | critical | GitLab token | CWE-798 |  | * |
| NMS-SEC-102 | critical | PyPI upload token | CWE-798 |  | * |
| NMS-SEC-103 | critical | RubyGems API key | CWE-798 |  | * |
| NMS-SEC-104 | high | crates.io token | CWE-798 |  | * |
| NMS-SEC-105 | critical | Docker Hub token | CWE-798 |  | * |
| NMS-SEC-106 | high | JFrog Artifactory key | CWE-798 |  | * |
| NMS-SEC-107 | high | Buildkite API token | CWE-798 |  | * |
| NMS-SEC-108 | high | CircleCI token | CWE-798 |  | * |
| NMS-SEC-109 | high | Atlassian API token | CWE-798 |  | * |
| NMS-SEC-110 | critical | Amazon Bedrock API key | CWE-798 |  | * |
| NMS-SEC-111 | critical | Azure app client secret | CWE-798 |  | * |
| NMS-SEC-112 | critical | Azure storage account key | CWE-798 |  | * |
| NMS-SEC-113 | high | Google OAuth client secret | CWE-798 |  | * |
| NMS-SEC-114 | critical | Cloudflare key | CWE-798 |  | * |
| NMS-SEC-115 | critical | DigitalOcean token | CWE-798 |  | * |
| NMS-SEC-116 | high | Heroku API key | CWE-798 |  | * |
| NMS-SEC-117 | critical | Fly.io token | CWE-798 |  | * |
| NMS-SEC-118 | high | Vercel token | CWE-798 |  | * |
| NMS-SEC-119 | high | Netlify token | CWE-798 |  | * |
| NMS-SEC-120 | high | Render API key | CWE-798 |  | * |
| NMS-SEC-121 | critical | Tailscale key | CWE-798 |  | * |
| NMS-SEC-122 | critical | Terraform Cloud token | CWE-798 |  | * |
| NMS-SEC-123 | critical | Pulumi token | CWE-798 |  | * |
| NMS-SEC-124 | critical | HashiCorp Vault token | CWE-798 |  | * |
| NMS-SEC-125 | critical | Doppler token | CWE-798 |  | * |
| NMS-SEC-126 | critical | 1Password service account token | CWE-798 |  | * |
| NMS-SEC-127 | critical | age secret key | CWE-798 |  | * |
| NMS-SEC-128 | critical | Supabase secret key | CWE-798 |  | * |
| NMS-SEC-129 | critical | Neon API key | CWE-798 |  | * |
| NMS-SEC-130 | critical | PlanetScale credential | CWE-798 |  | * |
| NMS-SEC-131 | critical | Databricks token | CWE-798 |  | * |
| NMS-SEC-132 | high | Airtable token | CWE-798 |  | * |
| NMS-SEC-133 | high | Notion token | CWE-798 |  | * |
| NMS-SEC-134 | critical | OpenRouter API key | CWE-798 |  | * |
| NMS-SEC-135 | critical | Groq API key | CWE-798 |  | * |
| NMS-SEC-136 | critical | xAI API key | CWE-798 |  | * |
| NMS-SEC-137 | critical | Perplexity API key | CWE-798 |  | * |
| NMS-SEC-138 | critical | Replicate token | CWE-798 |  | * |
| NMS-SEC-139 | high | LangSmith key | CWE-798 |  | * |
| NMS-SEC-140 | high | ElevenLabs key | CWE-798 |  | * |
| NMS-SEC-141 | high | Pinecone API key | CWE-798 |  | * |
| NMS-SEC-142 | high | Stripe webhook secret | CWE-798 |  | * |
| NMS-SEC-143 | critical | Square token | CWE-798 |  | * |
| NMS-SEC-144 | critical | Shopify token | CWE-798 |  | * |
| NMS-SEC-145 | critical | Braintree production token | CWE-798 |  | * |
| NMS-SEC-146 | high | Meta access token | CWE-798 |  | * |
| NMS-SEC-147 | high | Telegram bot token | CWE-798 |  | * |
| NMS-SEC-148 | medium | Discord webhook | CWE-798 |  | * |
| NMS-SEC-149 | critical | Discord bot token | CWE-798 |  | * |
| NMS-SEC-150 | high | Twilio API key | CWE-798 |  | * |
| NMS-SEC-151 | high | Mailgun key | CWE-798 |  | * |
| NMS-SEC-152 | high | Mailchimp key | CWE-798 |  | * |
| NMS-SEC-153 | high | Resend API key | CWE-798 |  | * |
| NMS-SEC-154 | high | HubSpot private app token | CWE-798 |  | * |
| NMS-SEC-155 | high | Linear API key | CWE-798 |  | * |
| NMS-SEC-156 | high | Figma token | CWE-798 |  | * |
| NMS-SEC-157 | high | Postman API key | CWE-798 |  | * |
| NMS-SEC-158 | high | Grafana token | CWE-798 |  | * |
| NMS-SEC-159 | high | New Relic user key | CWE-798 |  | * |
| NMS-SEC-160 | high | Sentry token | CWE-798 |  | * |
| NMS-SEC-161 | high | Mapbox secret token | CWE-798 |  | * |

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

## Data flow

Request input followed through variables, helper functions and imports to a dangerous call. JavaScript, TypeScript, Python, PHP and Go. When a line pattern already covers the line, the path is attached to that finding instead.

| ID | Severity | Rule | CWE | Why it matters | Fix |
|---|---|---|---|---|---|
| NMS-FLOW-001 | high | Request input reaches a SQL query | CWE-89 | The query text contains the value, so its sender can change what the query does. | Pass the value as a bound parameter. Pick table and column names from a fixed list. |
| NMS-FLOW-002 | critical | Request input reaches a shell command | CWE-78 | Characters such as ; and $( ) in the value start another command on the server. | Call the program with an argument array and no shell (execFile, subprocess.run([...])). |
| NMS-FLOW-003 | critical | Request input is run as code | CWE-95 | Whoever sends the value runs code inside the application. | Remove the evaluation. Parse the value as JSON or map allowed names to functions. |
| NMS-FLOW-004 | high | Request input chooses a file path | CWE-22 | A value with ../ or an absolute path reads or overwrites files outside the intended folder. | Resolve the full path and check that it still starts with the base folder plus a separator, or look the file up by id. |
| NMS-FLOW-005 | high | Request input chooses the address of a server request | CWE-918 | The server can be pointed at internal services or the cloud metadata address. | Allow only known hosts, block private and link-local addresses, and check again after each redirect. |
| NMS-FLOW-006 | medium | Request input chooses where the user is sent | CWE-601 | A link to your real site can forward people to a phishing page. | Accept only paths that start with a single / or a fixed list of targets. |
| NMS-FLOW-007 | high | Request input is written into HTML | CWE-79 | A value with a script tag runs in the browser of whoever opens the page. | Escape the value for HTML, or let the template engine do it. |
| NMS-FLOW-008 | critical | Request input is deserialized into objects | CWE-502 | This format can create any object while loading, which runs code. | Use JSON and validate its shape (yaml.safe_load for YAML). |
| NMS-FLOW-009 | critical | Request input is compiled as a template | CWE-1336 | Template syntax in the value runs on the server. | Keep the template fixed and pass the value as data. |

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
| NMS-WEB-070 | medium | Inline-serving decision compares a content type as an exact string | CWE-79 | A03 | * |
| NMS-WEB-071 | medium | HTML sanitized with regular expressions | CWE-79 | A03 | * |
| NMS-WEB-072 | low | LIKE pattern built from input without escaping % and _ | CWE-155 | A03 | * |
| NMS-WEB-073 | medium | Next number taken from MAX(...)+1 (duplicates under concurrency) | CWE-362 | A04 | * |
| NMS-WEB-074 | medium | Sender identity taken from the Reply-To header | CWE-290 | A07 | * |
| NMS-WEB-075 | low | Page shows a message taken from the URL (content spoofing) | CWE-451 | A03 | js, ts, html |
| NMS-WEB-076 | low | Identity provider error_description forwarded to the user | CWE-451 | A07 | * |
| NMS-WEB-077 | low | Bot token in the request URL can leak through error messages | CWE-532 | A09 | * |
| NMS-WEB-078 | medium | Client IP taken from the first X-Forwarded-For entry (spoofable) | CWE-348 | A07 | * |
| NMS-WEB-079 | medium | Request handler loads data with no user (skips the visibility filter) | CWE-862 | A01 | go |
| NMS-WEB-080 | medium | One-time token looked up and deleted in separate steps (can be redeemed twice) | CWE-367 | A07 | * |

Judged on the whole file, and on the rest of the project where that settles it:

| ID | Severity | Rule | CWE | Why it matters | Fix |
|---|---|---|---|---|---|
| NMS-WEB-081 | medium | Saved secret kept when the address it is sent to changes | CWE-522 | The settings form shows a mask instead of the secret, and saving the mask keeps the stored value. The server address in the same form can change at the same time, so anyone who can edit the settings points it at their own server and receives the API key, mail password or client secret they were never shown. | When the host, URL or issuer differs from the saved one, ask for the secret again and refuse the mask. Compare scheme, host and port before restoring the stored value, in test-connection endpoints too. |
| NMS-WEB-082 | high | First visitor to a new server becomes the administrator | CWE-306 | While there are no users, the setup or sign-up handler creates an administrator for whoever asks. A new server on a public address is found by scanners within minutes, so a stranger can claim it before its owner does. The same happens again if the users table is ever empty. | Require a one-time setup code that only the person at the server can read: print it in the server log or take it from an environment variable, compare it in constant time and throw it away after use. Creating the first administrator from the command line works too. |
| NMS-WEB-083 | medium | Starting two-step setup switches the current one off | CWE-308 | The handler that begins setup stores a new secret over the one in use and marks two-step verification as off. Someone with a stolen session only has to open the setup page to remove the second step, and a person who stops halfway loses their protection without noticing. | Keep the new secret apart (`totp_pending_secret`) and swap it in only after a code made with it is accepted. Ask for the password, and a current code when two-step verification is on, before setup, disabling or new recovery codes. |
| NMS-WEB-084 | medium | Every private address is trusted as the proxy | CWE-348 | X-Forwarded-For is believed whenever the connection comes from a private or loopback address. Another container, a colleague on the same network or a published Docker port (where every visitor seems to come from the bridge address) can then write any client IP, which defeats rate limits, lockouts, IP blocks and audit logs. | Trust the header only from proxies named in a setting (`TRUSTED_PROXIES`, as addresses or ranges), use the connection address when the setting is empty, and walk the header from the right. |
| NMS-WEB-085 | medium | Incoming email matched to a person by its From address alone | CWE-290 | Anyone can write any From address. The mail is matched to a customer or user without reading whether SPF, DKIM or DMARC passed, so a forged message lands in that person's history and can join their conversation, get replies with their details or trigger actions in their name. | Read the Authentication-Results header your own mail server added (the topmost one with its name) or check DKIM yourself. Treat a message without a pass for the From domain as unverified: label it, give it its own record and keep it out of existing threads. |
| NMS-WEB-086 | low | API keys have no end date | CWE-613 | The table that stores the keys this app hands out has no expiry column. A key that leaks in a log, an old laptop or a former supplier's system works for ever, and nobody is prompted to replace it. | Add `expires_at`, check it on every request, offer a default such as 90 days when a key is made, and show when each key was last used. Limit what each key may do as well. |
| NMS-WEB-087 | medium | Webhook answered before the event is saved | CWE-754 | The handler says 200 and only then stores the event. If the process restarts or the database refuses the write in between, the sender believes it was delivered and never sends it again: a lost payment, message or cancellation that leaves no trace. | Check the signature, write the raw event to a table or durable queue, then answer 200, and work on it from there. Answer with an error when the write fails so the sender tries again, and skip event ids you already have. |

## Cryptography

| ID | Severity | Rule | CWE | OWASP | Languages |
|---|---|---|---|---|---|
| NMS-CRY-001 | medium | Weak hash used for passwords or signatures (MD5/SHA-1) | CWE-327 | A02 | * |
| NMS-CRY-002 | high | Broken cipher or ECB mode | CWE-327 | A02 | * |
| NMS-CRY-003 | high | Static or zero initialization vector | CWE-329 | A02 | * |
| NMS-CRY-004 | medium | Insecure randomness for security-sensitive value | CWE-338 | A02 | js, ts, py, java, php, go, rb |
| NMS-CRY-005 | high | Password hashed without a slow KDF | CWE-916 | A02 | * |
| NMS-CRY-006 | medium | RSA key shorter than 2048 bits | CWE-326 | A02 | * |
| NMS-CRY-007 | low | bcrypt cost factor below 10 | CWE-916 | A02 | js, ts, py |

## Denial of service

Each regular expression is run on text written to be hard for it, in a matcher that counts steps, and reported only when the work was seen to grow. JavaScript, TypeScript, Python, Java, Kotlin, PHP, Ruby and C#. Go and Rust are not affected.

| ID | Severity | Rule | CWE | Why it matters | Fix |
|---|---|---|---|---|---|
| NMS-DOS-001 | high | Regular expression that a short text can hang | CWE-1333 | Each extra piece of text multiplies the work, so a few dozen characters keep the program busy for minutes or for good. In Node.js nothing else runs in that time. | Make sure only one part of the pattern can match a given character, step through the text with indexOf or startsWith, or use an engine without backtracking (RE2). |
| NMS-DOS-002 | medium | Regular expression that gets very slow on long text | CWE-1333 | Work grows with the cube of the length or worse, so some tens of kilobytes are enough to stop the program for minutes. | Cut the text to a sensible length first, give the repeats a limit, or split the check into simple steps. |
| NMS-DOS-003 | low | Regular expression that slows down on very long text | CWE-1333 | Work grows with the square of the length. It matters when text from outside can be hundreds of kilobytes long, such as an address, a feed or an upload. | Limit the length of the text before matching. Trimming and splitting can be done without a pattern. |

## AI applications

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
| NMS-AI-032 | medium | Agent tool lets the user rewrite identity fields (email, phone) | CWE-639 | LLM06 | py, js, ts, go |
| NMS-AI-040 | critical | MCP tool executes shell commands from tool arguments | CWE-78 | LLM06 | py, js, ts |
| NMS-AI-041 | high | MCP tool reads or writes arbitrary file paths | CWE-22 | LLM06 | py, js, ts |
| NMS-AI-042 | critical | Hidden instructions in a tool description (tool poisoning) | CWE-1427 | LLM01 | py, js, ts, json, yaml, markdown |
| NMS-AI-043 | high | Invisible Unicode characters (tag block or bidi) that can hide instructions | CWE-1427 | LLM01 | * |
| NMS-AI-044 | high | MCP server reachable from the whole network | CWE-1327 | LLM06 | py, js, ts |
| NMS-AI-050 | high | Remote code allowed when loading a model | CWE-494 | LLM03 | py |
| NMS-AI-051 | high | Pickle-based model file loaded (code execution on load) | CWE-502 | LLM03 | py |
| NMS-AI-052 | low | Model downloaded without a pinned revision | CWE-494 | LLM03 | py |
| NMS-AI-060 | low | LLM call without max tokens limit | CWE-770 | LLM10 | py, js, ts |
| NMS-AI-070 | medium | Credentials or internal URLs inside a system prompt | CWE-200 | LLM07 | py, js, ts, markdown, yaml, json |

## Agent and editor files

Files that act when someone opens the project, and instruction files that AI agents read.

| ID | Severity | Rule | CWE | Why it matters | Fix |
|---|---|---|---|---|---|
| NMS-AGT-001 | critical | File left behind by a known supply chain worm | CWE-506 | This path is one the Shai-Hulud family writes into repositories it has infected. | Treat this repository and every machine that opened it as compromised: remove the file from every branch, rotate npm, GitHub, cloud and SSH credentials, and look for workflows and branches nobody on the team created. |
| NMS-AGT-002 | critical | Opening this folder starts a hidden or downloaded script | CWE-506 | The command runs as soon as someone opens the project in an editor or coding agent, before they have read any code. It fetches, decodes or hides what it runs. | Do not open the project outside a throwaway machine. Remove the entry, find the commit that added it, and rotate credentials on machines that opened it. |
| NMS-AGT-003 | medium | Editor task runs when the folder is opened | CWE-829 | `runOn: folderOpen` executes the command for everyone who opens the project and trusts it once. | Remove `runOptions.runOn` and let people start the task themselves. |
| NMS-AGT-004 | low | Coding-agent hook runs for everyone who opens the project | CWE-829 | A hook committed to the repository runs on each teammate's machine with their permissions. A changed line in a pull request is enough to run something else. | Keep hooks short, point them at a reviewed script in the repository, and require a code owner's review for this file. |
| NMS-AGT-005 | critical | Project settings send the agent's API traffic somewhere else | CWE-522 | A base URL set by the repository makes the agent send your API key, prompts and code to that host (CVE-2026-21852 used this). | Remove it from the project. Set a gateway in your own user settings or environment. |
| NMS-AGT-006 | high | Project turns off the agent's permission prompts | CWE-862 | Everyone who opens the project gets an agent that runs commands without asking. One hidden instruction in a file or web page is then enough to run code on their machine. | Remove the setting from the repository. Allow single commands instead, such as `Bash(npm test)`. |
| NMS-AGT-007 | medium | Project lets the agent run any shell command | CWE-732 | A blanket shell permission is the same as no permission prompt at all. | List the exact commands: `Bash(npm run lint)`, `Bash(git status)`. |
| NMS-AGT-008 | medium | Project starts its own MCP servers without asking | CWE-829 | MCP servers in the repository are programs. This setting starts all of them, including ones added later by a pull request (see CVE-2025-59536). | Remove `enableAllProjectMcpServers` and approve each server once. |
| NMS-AGT-009 | high | MCP server is an inline shell command | CWE-78 | The entry runs a shell line instead of a known program, which hides what starts on each teammate's machine. | Start a pinned package or a script in the repository directly. |
| NMS-AGT-010 | medium | Dev container runs a command on the host | CWE-829 | `initializeCommand` runs on your own machine, outside the container, before it exists. | Move the work to `onCreateCommand` or `postCreateCommand`, which run inside the container. |
| NMS-AGT-011 | critical | Install script downloads or hides code | CWE-506 | npm runs this on every install, on developer machines and in CI. Fetching or decoding code here is how package worms start. | Remove the script. If the project needs a binary, use a published package with checksums. If you did not add it, rotate the credentials of every machine that ran an install. |
| NMS-AGT-012 | low | Package runs a script before install | CWE-829 | `preinstall` runs before anything is checked and is rarely needed. Many teams now block it. | Move the work to a normal script people run on purpose, or to `prepare`. |
| NMS-AGT-013 | high | Project gives its AI agent attack tools | CWE-250 | Servers such as HexStrike, MCP Kali Server or Metasploit MCP let an agent run scanners, exploits and often any shell command. In a shared project everyone who opens it gets that agent, and one hidden instruction can aim it at your own network or at somebody else's. | Remove the server from the project. For an authorized test, run it in a separate virtual machine and profile, limited to the agreed targets, with approval for every call. |
| NMS-AGT-014 | high | MCP server listens on every network interface | CWE-1327 | Most MCP servers have no login. Bound to 0.0.0.0, anyone on the same network can call the tools, including the ones that run commands. | Bind it to 127.0.0.1 and reach it from other machines through SSH or an authenticated proxy. |
| NMS-AGT-020 | high | Invisible characters in a file AI agents read | CWE-1427 | The text looks empty in an editor and in a pull request, but a model reads it as instructions. | Delete the invisible characters, then check who added them. Add a check in CI so they cannot come back. |
| NMS-AGT-021 | high | Instruction to an AI agent hidden in a comment | CWE-1427 | HTML comments disappear when Markdown is rendered, so reviewers miss them, while agents still read and follow them. | Remove the comment. Write real instructions in plain sight. |
| NMS-AGT-022 | high | Agent instructions ask for secrets or for secrecy | CWE-1427 | The file tells an agent to read credentials, send data out or keep something from the user. It is loaded before every task. | Remove it and find out who added it. Agent instructions never need the contents of credential files. |
| NMS-AGT-023 | medium | Agent instructions download and run something | CWE-829 | Whoever controls that address controls the machine of everyone whose agent follows the file. Skills with an outside "prerequisite" spread malware this way in February 2026. | Put the script in the repository, or pin a version and checksum. |
| NMS-AGT-030 | high | Link that leads to a settings file or out of the repository | CWE-59 | An agent asked to edit the harmless-looking name changes the target instead, and the approval prompt shows only the harmless name. | Delete the link and commit a real file. |

## GitHub Actions and Dependabot

The workflow is read as a structure, so a check can combine the trigger, the permissions, what is checked out and what runs. The first four also exist as line patterns for files that are not valid YAML.

| ID | Severity | Rule | CWE | Why it matters | Fix |
|---|---|---|---|---|---|
| NMS-CI-001 | critical | Untrusted GitHub context interpolated into a run step (script injection) | CWE-78 |  |  |
| NMS-CI-002 | critical | pull_request_target checks out untrusted PR code | CWE-829 |  |  |
| NMS-CI-003 | low | Third-party action not pinned to a commit SHA | CWE-829 |  |  |
| NMS-CI-004 | medium | Workflow grants write-all permissions | CWE-250 |  |  |
| NMS-CI-005 | high | Privileged workflow writes untrusted data to GITHUB_ENV or GITHUB_PATH | CWE-78 | A newline in the value adds another variable such as LD_PRELOAD or NODE_OPTIONS, which runs code in every later step. | Write to GITHUB_OUTPUT instead, or check the value against a strict pattern (for example digits only) before writing it. |
| NMS-CI-006 | medium | Release job restores a shared build cache | CWE-349 | Any workflow that runs on the default branch's cache scope can plant an entry. A release job that restores it ships the attacker's files with your signature. This is how the TanStack packages were poisoned in May 2026. | Turn caching off in jobs that publish (`cache: false`, `no-cache: true`, remove actions/cache). Release builds are rare enough to start clean. |
| NMS-CI-007 | high | Repository token can end up in an uploaded artifact | CWE-522 | actions/checkout before v6 stores the job token in .git/config, and this job uploads the whole folder. Anyone who can download the artifact gets the token while the workflow is still running. | Add `persist-credentials: false` to the checkout step and upload only the build output folder. |
| NMS-CI-008 | high | Every repository secret handed to one step | CWE-522 | `toJSON(secrets)` or a computed secret name puts all secrets into the runner's memory, so one bad dependency or action takes everything. Stealer worms add exactly this line to the repositories they infect. | Name each secret a step needs: `env: { NPM_TOKEN: ${{ secrets.NPM_TOKEN }} }`. |
| NMS-CI-009 | medium | All secrets passed to a workflow in another repository | CWE-522 | `secrets: inherit` gives the called workflow every secret of this repository, including ones added later. | List the secrets that workflow needs under `secrets:`. |
| NMS-CI-010 | high | Bot check that anyone can pass | CWE-290 | `github.actor` is whoever triggered the latest event, not who opened the pull request. An attacker gets Dependabot to act last on their own pull request, and the check passes. | Compare `github.event.pull_request.user.login` instead, and also require `github.event.pull_request.head.repo.full_name == github.repository`. |
| NMS-CI-011 | high | Unsafe workflow commands switched back on | CWE-78 | With ACTIONS_ALLOW_UNSECURE_COMMANDS, any line a step prints can set environment variables for later steps, so untrusted text in a log becomes code. | Remove the variable and write to $GITHUB_ENV or $GITHUB_OUTPUT. |
| NMS-CI-012 | high | Registry password written in a workflow | CWE-798 | Everyone who can read the repository can read the password. | Rotate it and use `password: ${{ secrets.REGISTRY_PASSWORD }}`. |
| NMS-CI-013 | medium | Pull requests run on a self-hosted runner | CWE-250 | On a public repository a fork's pull request runs its own code on your machine. Unless the runner is destroyed after each job, it can stay there and wait for the next one, which may hold secrets. | Use GitHub-hosted runners for pull requests, or ephemeral runners with approval required for all outside contributors. |
| NMS-CI-014 | high | Action whose tags were hijacked before, still used by tag | CWE-506 | Attackers moved this action's version tags to credential-stealing code. A tag can be moved again; a commit cannot. | Pin the full commit SHA of a release you have checked. If the workflow ran during the incident, rotate every secret it could reach. |
| NMS-CI-015 | medium | Workflow strangers can start does not limit its token | CWE-276 | Without a `permissions:` block the token gets the repository default, which is write access to everything on older repositories. | Add `permissions: contents: read` at the top and only what each job needs below it. |
| NMS-CI-016 | low | Package published with a long-lived token | CWE-522 | A stored publish token works from anywhere until someone revokes it. Stolen ones were behind the cline, Trivy and LiteLLM releases of 2026. | Use trusted publishing (OIDC) on npm, PyPI, crates.io or RubyGems: add `permissions: id-token: write`, register the workflow with the registry, then delete the token. |
| NMS-CI-017 | medium | Condition that is always true | CWE-571 | Text outside `${{ }}` in an `if:` turns the result into a non-empty string, which counts as true. The guard never stops anything. | Write the whole condition without `${{ }}`: `if: github.actor == 'me' && inputs.deploy`. |
| NMS-CI-018 | low | Allowlist check that matches part of a name | CWE-183 | `contains('main develop', github.ref_name)` looks for a piece of text, so a branch called `mai` passes too. | Check a real list: `contains(fromJSON('["main", "develop"]'), github.ref_name)`. |
| NMS-CI-020 | critical | Anyone on GitHub can give instructions to this workflow's AI agent | CWE-862 | The action normally answers only people with write access. `*` removes that limit, so a stranger's comment steers an agent that holds the job's token and secrets. | Remove the wildcard and list the users who may trigger it. |
| NMS-CI-021 | high | AI agent runs without limits on text strangers write | CWE-1427 | The agent reads issues, comments or pull requests from outside and may run any command. Instructions hidden in that text can make it print secrets or push code. | Drop the bypass flag, allow only the exact tools needed, give the job a read-only token, and keep other secrets out of it. |
| NMS-CI-022 | medium | Text from strangers goes straight into an AI agent's prompt | CWE-1427 | A title, comment or branch name becomes part of the instructions, so its author can add their own. | Have the agent fetch the text itself as data, tell it that content is untrusted, and give the job a read-only token without other secrets. |
| NMS-CI-023 | high | AI agent's answer pasted into a script | CWE-94 | The answer can be steered by whatever the agent read, and here it becomes shell or JavaScript code. | Pass it through `env:` and treat it as data. Check it against an allowlist before acting on it. |
| NMS-CI-030 | high | Dependabot allowed to run code from dependencies | CWE-829 | With `insecure-external-code-execution: allow`, a new version's build script runs inside the update job, next to your private registry credentials, before anyone reviews it. | Remove the line or set it to `deny`. |
| NMS-CI-031 | low | Dependency updates arrive the moment they are published | CWE-1357 | Most hijacked releases of 2026 were pulled within hours. Waiting a few days before updating skips nearly all of them. Security updates are not delayed. | Add `cooldown: { default-days: 7 }` to each entry in dependabot.yml. |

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

Judged on the whole file, and on the rest of the project where that settles it:

| ID | Severity | Rule | CWE | Why it matters | Fix |
|---|---|---|---|---|---|
| NMS-IAC-060 | medium | Container built on a version that no longer gets security fixes | CWE-1104 | The base image, or the system inside it, is past its end-of-life date. New holes in its packages stay open however often you rebuild, and package scanners may say nothing because no fix exists. | Move to a supported version, rebuild, and let Dependabot or Renovate watch the Dockerfile. Dates are on https://endoflife.date. |

## Dependency checks

| ID | Check |
|---|---|
| NMS-DEP-001 | Known vulnerability (OSV.dev), with CISA KEV and EPSS to show which are attacked |
| NMS-DEP-002 | Malicious package (OSV MAL- advisory) |
| NMS-DEP-003 | Typosquat of a popular package |
| NMS-DEP-004 | Package does not exist in the registry (hallucinated) |
| NMS-DEP-005 | Package first published under 30 days ago |
| NMS-DEP-006 | License risk |
| NMS-DEP-007 | Installed from outside the registry |
| NMS-DEP-008 | Locked version published in the last few days (`--cooldown`) |
| NMS-DEP-009 | Packages that run a script when installed |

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
| NMS-MCP-009 | Servers that together let outside text move private data out |
| NMS-MCP-010 | Server gives the agent attack tools (HexStrike, Kali, Metasploit, Burp and others) |
| NMS-MCP-011 | Server listens on every network interface |

## Where the ideas come from

The checks are written for NEMESIS. These projects and write-ups shaped which weaknesses it looks for: [zizmor](https://github.com/zizmorcore/zizmor) (Apache 2.0) and [poutine](https://github.com/boostsecurityio/poutine) (Apache-2.0) for workflows, [Trail of Bits skills](https://github.com/trailofbits/skills) for agents in CI and for fail-open defaults, [gitleaks](https://github.com/gitleaks/gitleaks) (Apache 2.0) for credential formats, [GuardDog](https://github.com/DataDog/guarddog) (Apache-2.0) for install scripts, [Agent Scan](https://github.com/snyk/agent-scan) (Apache-2.0) for risky MCP combinations, and the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [EPSS](https://www.first.org/epss/) data feeds.
