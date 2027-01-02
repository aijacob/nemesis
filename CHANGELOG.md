# Changelog

## 1.3.1 (2027-01-02)

GitHub Action
- Runs on Node 24. Node 20 stopped getting security fixes in April 2026.
- Sets up Node with `actions/setup-node@v7`, with its automatic npm cache off: it would fail in projects that name npm in `package.json` without a lockfile.
- Uploads its report with `codeql-action@v4`.

## 1.3.0 (2027-01-02)

334 rules, up from 236.

Finds what breaks after launch
- 54 checks for code under load, on a retry and with two requests at once: money spent twice, webhooks handled twice, one user's data served to another, missing timeouts, endless retries and queues, open WebSockets and cron routes, OAuth without `state`, N+1 queries, balances the browser sets itself, writes that never run, and errors that nobody sees.
- 5 checks for database migrations. They look at the newest files only, know which tables are new, and find data loss, locks, required columns without a default and renames that break the version still running.
- Kubernetes, Helm, Terraform, Compose and nginx files are read as a structure: 42 checks, up from 5 line patterns. The older rule ids stay the same.
- The verifying model has its own question for these. The old one asked for an attacker and would have thrown them out.

Finds regular expressions that hang
- Patterns are measured, not guessed at. Each one is run on text made to be hard for it, in a matcher that counts steps, and reported when the work multiplies (high), grows with the third power (medium) or with the square (low, one entry per file). The finding shows the text.
- JavaScript, TypeScript, Python, Java, Kotlin, PHP, Ruby and C#. Go and Rust are not affected by this problem.

Dependencies
- Gradle projects (Android, Kotlin, Java) are read: lockfiles, version catalogs and build files. Library names in the SBOM use the correct Maven form.

Also
- A Dockerfile or compose file built to be slow no longer holds up the base image check, which was new in 1.2.0.
- zizmor and gitleaks are credited under their own license again, which is MIT.

## 1.2.0 (2027-01-02)

Drawn from a study of 21 open-source security projects and the supply chain and coding-agent attacks of 2026, and an outside audit of a production support desk. 236 rules, up from 118.

Follows data, not only lines
- The license is now Apache 2.0 instead of MIT, with a NOTICE file that credits Athul Iyju Jacob. Versions already released stay under MIT.
- Request input is tracked through variables, helper functions and imported files to nine kinds of dangerous calls, in JavaScript, TypeScript, Python, PHP and Go. The path is shown in every report, exported as SARIF code flows and given to the model that verifies the finding.
- A pull request scan (`--diff`) also finds a hole when only one side of it changed, such as a database helper that stopped binding its parameter.
- Scans take about two to three times as long as before. A project of 2,800 files takes around 7 seconds.

Reads workflows as a structure
- 24 checks for GitHub Actions and Dependabot, up from 4 line patterns. They know who can start a workflow, what it checks out and what it holds, so severity fits the case.
- A title passed safely through `env:` is no longer reported as script injection.

Checks the files that act on their own
- 19 checks for coding-agent settings and hooks, editor tasks, dev containers, MCP launch commands, install scripts, instruction files and misleading links.
- Invisible characters in Markdown were skipped by mistake. They are found and decoded now.

Trust boundaries
- Eight checks from that audit (NMS-WEB-081 to 087, NMS-IAC-060): a masked secret restored although the address it is sent to changed, first-run setup that makes a stranger the administrator, two-factor setup that overwrites the working secret, `X-Forwarded-For` believed from any private address, inbound email trusted by From alone, API keys with no end date, webhooks answered before the event is stored, and base images past their end of life.
- On the audited code before its fixes they point at 11 lines behind the reported problems. After the fixes they report nothing. On 17 large open-source projects they reported 8 places in total.
- The deep review prompt covers the parts of the audit no pattern can see.
- `node scripts/update-support-ends.js` refreshes the end-of-life dates from endoflife.date.

Dependencies
- Vulnerabilities used in real attacks (CISA KEV) come first and count as critical. The others show their EPSS chance.
- New: versions published in the last 3 days (`--cooldown`), and packages that run a script when installed.

Works with other tools
- `nemesis import` reads SARIF, Gitleaks and Semgrep reports, merges duplicates, verifies each finding and hands it to `nemesis fix`.

Also
- A mistyped option (`--fail-onn low`) or severity is an error with exit code 2. Unknown options used to be ignored, so the gate stayed at its default without a word.
- `nemesis ci init` and the README name an exact release of the Action. They used `@v1`, a tag that does not exist, so the workflow failed.
- 61 more credential formats, found by the scan and masked before anything is sent.
- MCP audit: servers that together let outside text move private data out, servers that hand an agent attack tools (HexStrike, MCP Kali Server, Metasploit MCP, Burp), and servers open to the whole network.
- The verifier is told what is not a finding on its own, and to look for the place where a framework's protection is switched off. The deep review looks for security settings that fail open.

## 1.1.2 (2026-12-28)

- A file with one very long line, such as minified code, no longer keeps a scan busy for a minute or more. One such file in a pull request could stall the check.

## 1.1.1 (2026-12-24)

Fewer false alarms in JavaScript and TypeScript.

- Searching text with a regular expression (`/x/.exec(input)`) is no longer reported as running a shell command or an SQL query. Real `exec` calls on the same line, or with "regex" somewhere in the line, are now found where they were skipped before.
- `Map.get`, `app.get` and `fetch.get` with a template string are only reported as SQL when the text contains SQL.

The GitHub Action reports what it found.

- When there were findings, the Action stopped before writing the summary, the pull request comment and the scan results, so you only saw a failed job. It now writes all of them, then fails.
- Results are now uploaded to GitHub code scanning. That step was always skipped before.

## 1.1.0 (2026-12-21)

New checks drawn from a full security review of a production support desk. Run against that codebase before its fixes, the new rules flag the vulnerable lines behind 10 of the confirmed bugs.

- 12 new pattern rules (118 in all):
  - `NMS-WEB-070` inline-or-download decided by comparing a content type as an exact string (`image/svg+xml; charset=utf-8` slips through)
  - `NMS-WEB-071` HTML sanitized with regular expressions
  - `NMS-WEB-072` LIKE patterns built without escaping `%` and `_`
  - `NMS-WEB-073` numbers taken from `MAX(...)+1`
  - `NMS-WEB-074` sender identity taken from `Reply-To`
  - `NMS-WEB-075` page text taken from the URL (content spoofing on sign-in pages)
  - `NMS-WEB-076` identity provider `error_description` forwarded to the user
  - `NMS-WEB-077` bot token in the request URL, which error messages print
  - `NMS-WEB-078` client IP from the leftmost `X-Forwarded-For` entry
  - `NMS-WEB-079` Go handlers that load data with a nil user and skip the visibility filter
  - `NMS-WEB-080` one-time tokens read and deleted in separate steps
  - `NMS-AI-032` agent tools that let a chat user rewrite their email or phone
- Rules can now say what must not appear nearby (`notNear`), so fixed code stays quiet.
- `--deep` reviews and the Claude Code skill now walk a checklist of logic flaws patterns can't see: actions run as "system" on a user's behalf, side doors around visibility filters, identity linked on unverified data, delegated admin that reaches SSO, sockets that keep old permissions, features off in settings but live in the API, check-then-insert races and input that blocks a queue forever.

## 1.0.1 (2026-12-12)

- GitHub Action description shortened for the GitHub Marketplace listing.

## 1.0.0 (2026-12-12)

First release.

- `scan`: 106 pattern rules across 15+ languages and config formats, model verification of every candidate, independent refutation pass for high and critical findings, `--deep` model-led review, `--diff` for pull requests, secret redaction before any model call
- `fix`: one branch per finding, validated search-and-replace edits, tests gate the commit, one retry with the failure output, `--pr` through the GitHub CLI or `GITHUB_TOKEN`, never touches the base branch
- `deps` and `sbom`: 13 lockfile formats, OSV.dev vulnerabilities and malicious packages, hallucinated and brand-new package detection, typosquats, non-registry sources, license risk, CycloneDX 1.5
- `mcp`: repo and user MCP config audit, MCP server source checks for tool poisoning and unsafe tool implementations
- `redteam`: 10 categories plus custom policies, 16 layerable transforms, crescendo ladders, adaptive attacker, canary and marker verdicts, sandboxed command targets, openai / anthropic / http / command / demo targets
- `console`: hardened local web console
- Reports: text, JSON, SARIF 2.1.0, Markdown, HTML, JUnit, CSV
- GitHub Action, Claude Code plugin with skill and slash commands, library API
- 10 model providers plus any OpenAI-compatible endpoint
- Zero runtime dependencies, zero telemetry
