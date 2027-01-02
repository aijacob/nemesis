# Detection rules

334 rules. Generated from `src/scan/rules/` and `src/audit/` by `npm run docs`; do not edit by hand. Run `nemesis rules` for the list in your version.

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

Kubernetes, Helm, Terraform, Compose and nginx files are read as a structure. The others are line patterns.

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
| NMS-IAC-020 | low | Kubernetes workload may run as root | CWE-250 | Nothing here stops the container from running as root, so a bug in the app is a bug with root rights inside the container. | Set `securityContext: { runAsNonRoot: true, allowPrivilegeEscalation: false }` on the pod or container. |
| NMS-IAC-021 | high | Kubernetes Secret with its value in the repository | CWE-312 | Base64 is an encoding, not encryption. Everyone who can read this repository can read the secret. | Rotate the value, then keep it out of git: External Secrets, Sealed Secrets, SOPS, or `kubectl create secret` from your secret manager. |
| NMS-IAC-022 | high | Kubernetes role that can do everything | CWE-269 | Whoever takes over a pod with this role controls the cluster: every secret, every workload. | List the exact `resources` and `verbs` the workload uses. Keep `cluster-admin` for people, not for pods. |
| NMS-IAC-023 | critical | Kubernetes role given to anonymous users | CWE-306 | Requests with no login get this role. If the API server can be reached, so can everything the role allows. | Remove `system:anonymous` and `system:unauthenticated` from the subjects. |
| NMS-IAC-024 | high | Database service reachable from outside the cluster | CWE-284 | A LoadBalancer or NodePort service on a database port puts the database on the network, where scanners find it within hours. | Use `type: ClusterIP`. For your own access use `kubectl port-forward` or a VPN. |
| NMS-IAC-025 | medium | Ingress without TLS | CWE-319 | Traffic to these hosts, logins included, can travel unencrypted. | Add a `tls:` block with a certificate (cert-manager issues and renews them), and redirect HTTP to HTTPS. |
| NMS-IAC-026 | low | Kubernetes image with no fixed version | CWE-1104 | `latest` changes underneath you: two pods of one deployment can run different code, and there is no version to roll back to. | Use a version tag or a digest, and change it on each release. |
| NMS-IAC-027 | low | Kubernetes container without a memory limit | CWE-770 | One leaking or attacked pod can use up the node and take its neighbours down. Without requests, autoscaling has nothing to measure either. | Set `resources.requests` for cpu and memory, and `resources.limits.memory`. |
| NMS-IAC-028 | low | Kubernetes workload without a readiness probe |  | Traffic reaches a new pod before the app can answer, so every rolling deploy drops requests, and a stuck pod stays in rotation. | Add a `readinessProbe` on a cheap health endpoint. Add a `livenessProbe` that checks only the process itself, never the database. |
| NMS-IAC-029 | low | Kubernetes CronJob can overlap itself | CWE-362 | The default is to start the next run even when the last one is still going. Two runs at once send mail twice or bill twice. | Set `concurrencyPolicy: Forbid` (and `startingDeadlineSeconds`), and make the job safe to run twice. |
| NMS-IAC-030 | medium | Password written in Helm values | CWE-1392 | Everyone who installs the chart without changing it gets the same password, and it stays in git. | Leave the value empty and fail the install with `required`, or point to an `existingSecret`. |
| NMS-IAC-031 | low | Helm dependency not pinned or fetched over HTTP | CWE-1104 | The next `helm dependency update` can bring in other code than the one you tested. | Use an exact `version`, an https or oci repository, and commit Chart.lock. |
| NMS-IAC-032 | high | Database with a public address | CWE-284 | The password is then the only thing between the internet and your data. | Set `publicly_accessible = false` (or remove the open network) and connect from inside the VPC. |
| NMS-IAC-033 | medium | Traffic allowed without TLS, or with an old version of it | CWE-319 | What passes through here can be read or changed on the way. | Serve HTTPS only with TLS 1.2 or newer, and make the plain HTTP listener a redirect. |
| NMS-IAC-034 | critical | Cloud role that outsiders can take on | CWE-284 | The trust policy does not say who may use this role, so another account (or any repository on GitHub) can. | Name the exact principal. For GitHub Actions add a condition on `token.actions.githubusercontent.com:sub` with your organisation, repository and branch. |
| NMS-IAC-035 | high | Secret written in Terraform | CWE-798 | It is in git, in the plan output and in the state file. | Rotate it. Read it from a secret manager with a data source, or pass it as a `sensitive` variable without a default. |
| NMS-IAC-036 | medium | Cloud function or API anyone can call | CWE-306 | No login is needed at the gateway. If the code does not check the caller either, the function and its bill are open to everyone. | Use IAM or an authorizer, or make sure the function checks every request itself and has a rate limit. |
| NMS-IAC-037 | medium | Server answers the old metadata service | CWE-918 | With version 1 a single SSRF bug in the app hands out the server's cloud credentials. That is how the Capital One breach worked. | Set `http_tokens = "required"` in `metadata_options`. |
| NMS-IAC-038 | medium | Database without automatic backups |  | A bad migration, a wrong delete or an attacker leaves nothing to go back to. | Set a `backup_retention_period` of 7 days or more (or turn on point-in-time recovery), and try a restore once. |
| NMS-IAC-039 | low | Database or bucket can be deleted by one bad plan |  | A renamed resource or a wrong workspace makes Terraform delete and recreate it, and there is no last snapshot. | Set `deletion_protection = true` and `skip_final_snapshot = false`, and `lifecycle { prevent_destroy = true }` on anything that holds data. |
| NMS-IAC-040 | low | Terraform module or provider without a version | CWE-1104 | The next `init` can bring different code that runs with your cloud admin rights. | Set `version` on registry modules and providers, add `?ref=<commit>` to git sources, and commit `.terraform.lock.hcl`. |
| NMS-IAC-041 | low | Queue without a dead letter queue |  | A message that always fails is retried until it expires. It costs money, blocks others in a FIFO queue, and then disappears without a trace. | Add a `redrive_policy` with a second queue and `maxReceiveCount` of about 5, and an alarm on that queue. |
| NMS-IAC-042 | medium | Database in Compose without a volume |  | The data lives inside the container. The next `docker compose up` with a new image, or a `down`, deletes it. | Mount a named volume on the data folder and back it up off this server. |
| NMS-IAC-043 | high | nginx alias lets visitors leave the folder | CWE-22 | `location /files` without a closing slash together with `alias /srv/files/` turns `/files../` into the parent folder, so its files can be downloaded. | End both with a slash: `location /files/ { alias /srv/files/; }`. |
| NMS-IAC-044 | medium | nginx accepts old TLS versions | CWE-326 | SSL 3, TLS 1.0 and TLS 1.1 have known weaknesses and were retired years ago. | Use `ssl_protocols TLSv1.2 TLSv1.3;`. |
| NMS-IAC-045 | medium | nginx puts the decoded path into a header | CWE-93 | `$uri` is decoded, so `%0d%0a` in the address becomes a line break and an attacker can add response headers. | Use `$request_uri` in redirects and headers. |
| NMS-IAC-046 | low | nginx lists folder contents | CWE-548 | Visitors can browse every file, including the ones nobody was meant to find. | Remove `autoindex on;`. |
| NMS-IAC-047 | high | nginx cache can serve one user's page to another | CWE-524 | The proxy is told to ignore the app's Cache-Control or Set-Cookie headers, so a page made for one signed-in person is stored and given to the next. | Remove `Cache-Control` and `Set-Cookie` from `proxy_ignore_headers`, and add `proxy_cache_bypass` and `proxy_no_cache` for requests with a session cookie or Authorization header. |
| NMS-IAC-048 | medium | Kubernetes role that leads to full control | CWE-269 | Reading secrets, starting pods or opening a shell in them is enough to take over other apps in the cluster, and often the cluster. | Name the one secret with `resourceNames`, and drop `pods/exec` and the right to create pods, roles or bindings. |
| NMS-IAC-049 | low | Kubernetes restarts pods that are only busy |  | The liveness probe asks the same question as the readiness probe. Under load, or while the database is slow, all pods fail it together and are restarted, which makes it worse. | Let the liveness probe check only that the process answers, on its own path, with a higher `failureThreshold`. |
| NMS-IAC-050 | low | Disruption budget that allows no disruption |  | Nodes can then never be emptied, so cluster upgrades and security patches of the nodes hang. | Run at least two replicas and set `maxUnavailable: 1`. |
| NMS-IAC-051 | medium | Kubernetes API version that no longer exists |  | The cluster refuses this file, or will after its next upgrade, in the middle of a deploy. | Change `apiVersion` to the current one, and check the fields that moved. |
| NMS-IAC-052 | medium | nginx drops the security headers for part of the site | CWE-693 | As soon as a `location` has one `add_header` of its own, it no longer gets any of those set above it. The pages under it are served without them. | Repeat all headers in that location, put them in a file and `include` it in both places, or on nginx 1.29.3 and newer use `add_header_inherit merge;`. |
| NMS-IAC-053 | high | nginx lets every website read signed-in answers | CWE-942 | The answer repeats whatever origin asked and allows cookies, so any page your user opens can read their data. | Use a `map` with your own addresses, and send the header only for those. |
| NMS-IAC-054 | high | Visitor chooses where nginx connects to | CWE-918 | The target comes from the request, so anyone can use your server to reach your internal network or the cloud metadata service. | Name the target yourself, or pick it from a `map` with fixed entries. |
| NMS-IAC-055 | low | nginx status page open to everyone | CWE-497 | It shows how busy the server is, which helps to time an attack. | Add `allow 127.0.0.1; deny all;` to that location. |
| NMS-IAC-060 | medium | Container built on a version that no longer gets security fixes | CWE-1104 | The base image, or the system inside it, is past its end-of-life date. New holes in its packages stay open however often you rebuild, and package scanners may say nothing because no fix exists. | Move to a supported version, rebuild, and let Dependabot or Renovate watch the Dockerfile. Dates are on https://endoflife.date. |

## Database migrations

Only the five newest files of each folder count: the older ones have run. A table created in the same file is empty, so nothing in it can be locked or lost.

| ID | Severity | Rule | CWE | Why it matters | Fix |
|---|---|---|---|---|---|
| NMS-MIG-001 | medium | Migration deletes data for good |  | There is no undo: going back to the previous version of the code does not bring the data back. | Take a backup first and check that it restores. For a column, ship the code that no longer uses it, wait a few days, and drop it in a later migration. Give every DELETE and UPDATE a WHERE. |
| NMS-MIG-002 | medium | Migration breaks the version that is still running |  | During a deploy the old code runs for a while against the new schema. It still asks for the old name, so visitors get errors, and going back to the old version no longer works. | Do it in steps: add the new column or table, write to both, copy the old rows, switch the reading, and remove the old one in a later release. A view with the old name also works for tables. |
| NMS-MIG-003 | medium | Migration fails as soon as the table has rows |  | A new required column without a default has no value for the rows that are already there. It passes on an empty database and stops the deploy in production. | Add a DEFAULT, or add the column without NOT NULL, fill it, and then set NOT NULL. |
| NMS-MIG-004 | low | Migration locks a table while it works | CWE-667 | PostgreSQL blocks writes (or everything) on the table until the whole of it has been read or rewritten. On a big table the app stands still for minutes. | Indexes: `CREATE INDEX CONCURRENTLY`, alone in its file. Foreign keys and checks: add them `NOT VALID`, then `VALIDATE CONSTRAINT` in the next migration. Set `lock_timeout` so a blocked migration gives up instead of blocking everyone. |
| NMS-MIG-005 | medium | Concurrent index inside a transaction |  | PostgreSQL refuses `CONCURRENTLY` in a transaction, so this migration always fails. | Take it out of BEGIN and COMMIT, and put it alone in its own file, because most tools wrap a file with several statements in one transaction. |

## Under load, on a retry, at the same time

Faults that pass every test on a laptop: two requests at once, a second delivery, a service that stops answering, one user's page in another user's cache. The function around a line decides.

| ID | Severity | Rule | CWE | Why it matters | Fix |
|---|---|---|---|---|---|
| NMS-RUN-001 | medium | Two requests at once can spend the same balance | CWE-362 | The value is read, changed in code and written back. Two requests that read it at the same moment both succeed, and one change disappears. Attackers send twenty at once on purpose. | Let the database do the arithmetic and the check in one statement: `UPDATE ... SET balance = balance - $1 WHERE id = $2 AND balance >= $1`, then look at the number of changed rows. In Prisma: `updateMany({ where: { id, balance: { gte: amount } }, data: { balance: { decrement: amount } } })`. Or lock the row with `SELECT ... FOR UPDATE` in a transaction. |
| NMS-RUN-002 | high | One user's data kept in a variable all users share | CWE-488 | A variable outside the handler lives as long as the server. While one request waits, another overwrites it, so a user can be treated as someone else. | Keep it in the handler and pass it on, put it on the request object, or use AsyncLocalStorage (Python: contextvars). |
| NMS-RUN-003 | low | Related writes without a transaction | CWE-662 | If the second write fails, the first one stays: an order without its payment, credits taken for nothing. | Put the writes in one transaction (`prisma.$transaction`, `BEGIN ... COMMIT`, or one database function on Supabase). |
| NMS-RUN-004 | medium | Lock that is never released after a crash | CWE-667 | If the process dies while it holds the lock, nobody can take it again and the job stops until someone deletes the key by hand. | Set the expiry in the same command: `SET key token NX PX 30000`. |
| NMS-RUN-005 | low | Lock deleted without checking who holds it | CWE-667 | When the job takes longer than the lock lasts, it deletes the lock of the next job, and two run at once. | Store a random token in the lock and delete it only when the token still matches, in one Lua script, or use a library such as Redlock. |
| NMS-RUN-006 | medium | Webhook handled again when it is sent again | CWE-294 | Payment providers send the same event more than once by design. Here each delivery adds credits, creates a record or sends mail again. | Save the event id in a table with a unique index before doing the work, in the same transaction, and answer 200 when it is already there. |
| NMS-RUN-007 | medium | Signed webhook accepted however old it is | CWE-294 | The signature is checked but not the age of the message, so a copied request can be sent again for ever. | Refuse messages whose signed timestamp is more than 5 minutes away from the server's clock. |
| NMS-RUN-008 | high | Payment retried without an idempotency key | CWE-837 | When the answer is lost on the way, the charge has already happened. The retry charges the customer again. | Make one key per order, outside the loop, and send it with each try (`{ idempotencyKey }` in Stripe). |
| NMS-RUN-009 | low | Payment created without an idempotency key | CWE-837 | A double click, a client retry or a lost answer can create the payment twice. | Pass a key made from your own order id: `stripe.paymentIntents.create(params, { idempotencyKey: order.id })`. |
| NMS-RUN-010 | medium | Failed message goes back in the queue for ever | CWE-835 | A message that can never succeed is delivered again at once, thousands of times a minute, and blocks the ones behind it. | Count the tries and send the message to a dead letter queue after about five (`nack(msg, false, false)` with a `deadLetterExchange`), and alert on that queue. |
| NMS-RUN-011 | low | Failed background jobs go unnoticed | CWE-778 | Nothing listens for jobs that failed, so a broken job is found by a customer. | Add `worker.on('failed', ...)` that reports the error, and set `attempts` with an exponential `backoff`. |
| NMS-RUN-012 | low | Call to another service without a timeout | CWE-400 | When that service hangs, every request here that needs it hangs too, until the server has no free connections and is down as well. | Set a limit on every outgoing call: `fetch(url, { signal: AbortSignal.timeout(10_000) })`, `axios.create({ timeout: 10_000 })`, `requests.get(url, timeout=10)`. |
| NMS-RUN-013 | low | Web server without timeouts | CWE-400 | Clients that send one byte a minute keep connections open for ever. A few hundred of them take the server down. | Go: use `http.Server` with `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout` and `IdleTimeout`. Node: keep the default `requestTimeout` and `headersTimeout`. |
| NMS-RUN-014 | low | Retry without a pause | CWE-400 | All tries are used up in a few milliseconds, while the other service is still down, and the extra traffic keeps it down. | Wait longer after each try and add some chance: `await sleep(Math.random() * 2 ** attempt * 200)`. Stop after about five tries, and do not retry 4xx answers other than 429. |
| NMS-RUN-015 | medium | Retry loop with no end and no pause | CWE-835 | When the call keeps failing, this loop runs at full speed for ever and takes the server with it. | Count the tries, wait longer after each one, and give up with an error. |
| NMS-RUN-016 | low | Outside call while a database transaction is open | CWE-667 | Rows stay locked and a connection stays taken for as long as the other service needs. The call also cannot be undone when the transaction is rolled back. | Do the outside call before or after the transaction. When both must happen, save a job in the same transaction and let a worker make the call (the outbox pattern). |
| NMS-RUN-017 | low | Slow work that stops the whole server | CWE-400 | This call blocks the one thread that serves everybody. While it runs, no other request gets an answer. | Use the async version (`bcrypt.hash`, `scrypt`, `execFile`), or in Python `await asyncio.sleep`, httpx, or a plain `def` route. |
| NMS-RUN-018 | medium | New database connection pool for every request | CWE-400 | Every request opens its own connections. A little traffic is enough to reach the database's limit, and then nothing works. | Create the client once outside the handler and reuse it. On serverless also use a pooler (PgBouncer, Supavisor, Neon pooling, Prisma Accelerate). |
| NMS-RUN-019 | low | In-memory store that only grows | CWE-401 | Entries are added per request or per visitor and never removed. The server slows down, then crashes, and anyone can speed that up with random keys. | Remove entries after a time and set a maximum size (`lru-cache` with `max` and `ttl`), or keep them in Redis with an expiry. |
| NMS-RUN-020 | medium | Login sessions kept in server memory | CWE-401 | Without a `store`, express-session uses one that leaks memory and is not meant for production. Every deploy logs everyone out, and with two servers people are logged out at random. | Set `store` to Redis or your database (`connect-redis`, `connect-pg-simple`). |
| NMS-RUN-021 | medium | Live stream that keeps running after the visitor left | CWE-772 | The timer or subscription is never stopped, so every page reload adds one more, for ever. | Stop it when the connection closes: `req.on('close', ...)`, `request.signal.addEventListener('abort', ...)`, or `cancel()` of the ReadableStream. |
| NMS-RUN-022 | low | Timer or connection left open by a component | CWE-772 | Each time the component appears it starts another one, so the page gets slower and sends more and more requests. | Return a function from the effect that calls `clearInterval`, `close()` or `removeEventListener`. |
| NMS-RUN-023 | medium | Request body read without a size limit | CWE-770 | One request with a body of a few gigabytes fills the memory and stops the server. | Count the bytes and stop with 413 above your limit, or use a parser with a `limit` of about 1 MB. |
| NMS-RUN-024 | low | Request loads a whole table | CWE-770 | Fine with ten rows. With a hundred thousand it is slow, expensive and can stop the server. | Add a limit and a cursor (`take: 50`, `LIMIT 50`), and select only the columns you show. |
| NMS-RUN-025 | low | Database query inside a loop (N+1) | CWE-1073 | A list of 200 items makes 200 round trips to the database. It is the most common reason an app becomes slow as it grows. | Load everything in one query with `include`, a join, `WHERE id IN (...)`, or in Django `select_related` and `prefetch_related`. |
| NMS-RUN-026 | low | As many outside calls at once as there are items | CWE-770 | `Promise.all` over a list starts every call together. A long list hits the rate limit of the other service, or your own memory and bill. | Limit how many run at once (`p-limit`, batches of 10), or put the items in a queue. |
| NMS-RUN-027 | low | Page asks the server for news every moment | CWE-400 | Every open tab sends a request every second or two, also in the background. A thousand visitors are half a million requests an hour, and you pay for each. | Poll every 15 to 30 seconds and stop while the tab is hidden, or use Server-Sent Events or a WebSocket. |
| NMS-RUN-028 | high | Personal answer marked as cacheable for everyone | CWE-524 | The answer depends on who is signed in, but the header (or the cache) lets a CDN keep it and hand it to the next visitor. | Send `Cache-Control: private, no-store` on anything that depends on the user. Put the user id in the key of a server-side cache. |
| NMS-RUN-029 | medium | WebSocket server that lets anyone connect | CWE-306 | The login check of your pages does not cover sockets. Anyone who knows the address can connect, listen and send. | Check the session or a short-lived token during the upgrade (`handleUpgrade`, `io.use`), close with 4401 when it is missing, and check rights again on every message. |
| NMS-RUN-030 | medium | WebSocket trusts the cookie but not the origin | CWE-1385 | Browsers send cookies with a socket opened by any website, so another site can open one as your user. | Compare the `Origin` header with your own address during the upgrade, or use a token that the page has to send. |
| NMS-RUN-031 | low | WebSocket messages up to 100 MB accepted | CWE-770 | That is the default of `ws`. A few clients sending the largest message fill the memory. | Set `maxPayload` (64 KB is enough for most apps) and limit messages per second. |
| NMS-RUN-032 | medium | Scheduled job anyone can start | CWE-306 | The address of a cron route is easy to guess. Anyone can run the job as often as they like: mails, charges, AI calls. | Compare the `Authorization` header with `Bearer ${process.env.CRON_SECRET}` and answer 401 otherwise. Make the job skip when another run is still going. |
| NMS-RUN-033 | medium | Text messages without a limit | CWE-799 | Fraudsters use such endpoints to send thousands of messages to expensive numbers they earn from. You pay the bill. | Limit by phone number, by address and per day in total, allow only the countries you serve, and turn on your provider's fraud guard. |
| NMS-RUN-034 | medium | Setting that turns a security check off | CWE-489 | One wrong variable in production opens the app, and nothing on screen shows it. | Remove the switch, or make it impossible in production: `if (process.env.NODE_ENV !== 'production' && ...)`, and stop at start-up when it is set there. |
| NMS-RUN-035 | high | OAuth sign-in without a state value | CWE-352 | Without it an attacker can finish a login they started in someone else's browser, and link their own account to the victim's. | Make a random `state`, keep it in an HttpOnly cookie, compare it in the callback, and use PKCE. A library such as Auth.js, Arctic or openid-client does this for you. |
| NMS-RUN-036 | medium | OAuth in the browser or app without PKCE | CWE-287 | A public client cannot keep a secret, so whoever catches the code can trade it for the user's token. | Send `code_challenge` with `code_challenge_method=S256`, and the verifier when you trade the code. |
| NMS-RUN-037 | low | Token check accepts any algorithm | CWE-347 | The token itself then says how it wants to be checked. With older libraries or a public key that has been enough to forge one. | Name the algorithm you use: `jwt.verify(token, key, { algorithms: ['HS256'] })`. |
| NMS-RUN-038 | low | Expired tokens accepted for a long time | CWE-613 | The tolerance is there for clocks that differ by seconds. This much keeps stolen tokens alive after they expired. | Use 30 to 60 seconds, and keep the server's clock in sync with NTP. |
| NMS-RUN-039 | medium | Visitor can choose their own IP address | CWE-348 | Trusting every proxy means the first address in X-Forwarded-For counts, and the visitor writes that one. Rate limits and IP blocks no longer work. | Set the number of proxies you really have (`app.set('trust proxy', 1)`) or their addresses. |
| NMS-RUN-040 | medium | gRPC without encryption | CWE-319 | Calls and their tokens travel readable, and nobody checks that the other side is who it says it is. | Use TLS credentials, or mutual TLS between your own services. |
| NMS-RUN-041 | medium | App changes the database schema by itself |  | A renamed field is a dropped column to this setting: the data in it is gone at the next start, without a question. | Turn it off outside development and use migrations that you review and can undo. |
| NMS-RUN-042 | medium | Deploy pushes the schema instead of running migrations |  | There is no history, no review and no way back, and a rename can drop a column with everything in it. | Run `prisma migrate deploy` or `drizzle-kit migrate` in the deploy step, and keep `push` for local work. |
| NMS-RUN-043 | high | Internal monitoring pages open to everyone | CWE-497 | These pages show memory, settings, environment values and routes, sometimes a full memory dump with passwords in it. | Expose only `health`, and serve the rest on an internal port or behind a login. |
| NMS-RUN-044 | medium | Database write that never happens | CWE-252 | Prisma and Supabase send a query only when something awaits it. This line builds the query and throws it away, without an error. | Put `await` in front of it. |
| NMS-RUN-045 | low | Supabase write whose error is never looked at | CWE-252 | supabase-js does not throw. When a policy or a constraint refuses the write, this line carries on and the user is told that it worked. | Read the error: `const { error } = await supabase.from(...)...; if (error) throw error;`, or add `.throwOnError()`. |
| NMS-RUN-046 | low | Failed write or payment is silently ignored | CWE-390 | The catch block does nothing, so an order that was not saved looks like one that was. You find out from the customer. | Report the error (Sentry or your logger) and tell the caller, or throw it again. |
| NMS-RUN-047 | low | Server keeps going after a crash | CWE-755 | After an uncaught exception the state of the process is unknown: locks held, answers never sent. Carrying on hides the bug and serves broken pages. | Log the error, then `process.exit(1)` and let the host start a fresh one. |
| NMS-RUN-048 | low | Next.js redirect caught as an error |  | `redirect()` and `notFound()` work by throwing. Inside this try the catch block gets them, so the user stays on the page or sees an error. | Call `redirect()` after the try block, or pass such errors on with `unstable_rethrow(error)` at the top of the catch. |
| NMS-RUN-049 | low | Background task that Python may throw away |  | The event loop keeps only a weak reference to a task. Without one of your own it can be collected in the middle of its work, without an error. | Keep it in a set until it is done (`tasks.add(t); t.add_done_callback(tasks.discard)`), or use a TaskGroup. |
| NMS-RUN-050 | low | Cache entry without an expiry | CWE-770 | It stays until someone deletes it: visitors keep seeing old data, and Redis fills up until it refuses writes or throws away other keys. | Give every cache key a lifetime: `redis.set(key, value, 'EX', 300)` or `{ ex: 300 }`. |
| NMS-RUN-051 | medium | Page obeys messages from any other site | CWE-346 | Any page that embeds or opens yours can send it a message. Without a look at the sender it does what the message says. | Start the handler with `if (event.origin !== 'https://your-site.example') return;`. |
| NMS-RUN-052 | medium | Opening a link changes data | CWE-650 | Browsers, link previews, mail scanners and search engines open GET addresses on their own, and a picture on another site can do it as your signed-in user. Each time, this runs. | Do the change in a POST (or a Server Action), and let GET only read. |
| NMS-RUN-053 | medium | Development server used in production | CWE-489 | It is slow, serves one visitor at a time or rebuilds on each request, and shows source code and stack traces. | Build first and start the real server: `next build` and `next start`, `vite build` behind a web server, `gunicorn` or `uvicorn` without `--reload`. |
| NMS-RUN-054 | high | Browser decides the balance or the plan | CWE-602 | This runs on the visitor's own machine. Whoever opens the developer tools can send any number of credits or a paid plan, and a policy that lets people edit their own row allows it. | Change it on the server only: in a webhook, an Edge Function or a database function that checks the payment. Then stop users from changing it: `REVOKE UPDATE ON profiles FROM authenticated; GRANT UPDATE (full_name, avatar_url) ON profiles TO authenticated;`. Taking away only the one column does nothing while the whole table is granted. |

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

The checks are written for NEMESIS. These projects and write-ups shaped which weaknesses it looks for: [zizmor](https://github.com/zizmorcore/zizmor) (MIT) and [poutine](https://github.com/boostsecurityio/poutine) (Apache-2.0) for workflows, [Trail of Bits skills](https://github.com/trailofbits/skills) for agents in CI and for fail-open defaults, [gitleaks](https://github.com/gitleaks/gitleaks) (MIT) for credential formats, [GuardDog](https://github.com/DataDog/guarddog) (Apache-2.0) for install scripts, [Agent Scan](https://github.com/snyk/agent-scan) (Apache-2.0) for risky MCP combinations, [Squawk](https://github.com/sbdchd/squawk) (Apache-2.0) and [strong_migrations](https://github.com/ankane/strong_migrations) (MIT) for database migrations, [KubeLinter](https://github.com/stackrox/kube-linter) (Apache-2.0) and [kube-score](https://github.com/zegl/kube-score) (MIT) for Kubernetes, [Gixy](https://github.com/dvershinin/gixy) (MPL-2.0) for nginx, [flake8-async](https://github.com/python-trio/flake8-async) (MIT) and [Unfault](https://unfault.dev) for code under load, and the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [EPSS](https://www.first.org/epss/) data feeds.
