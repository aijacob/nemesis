# How NEMESIS compares

NEMESIS was built after studying [0security](https://github.com/0sec-labs/0security) (v0.49.0, December 2026), a capable open-source AI security agent. The goal was to cover the same core jobs with a smaller, safer and fully free tool. This page is honest in both directions.

## Where NEMESIS is different

| | NEMESIS | 0security |
|---|---|---|
| Telemetry | **None.** No analytics or crash-reporting code exists. | Anonymous usage events (PostHog) and crash reports on by default; opt out with `DO_NOT_TRACK=1`. |
| Licensing | **Apache 2.0, every feature free.** | MIT/Apache core; SAML, SCIM, audit export, more than 5 team seats, Bitbucket PR review and more need an enterprise license. |
| Runtime dependencies | **0.** Plain Node.js 20+. | TypeScript monorepo with a large dependency tree, a Rust scanner binary and a separate Python engine. |
| Install | `npx nemesis-security` | `curl … | bash` installer (checksum and attestation verified), Docker or source. |
| Windows | First-class: no shell anywhere, path handling tested. | Supported; sandboxing on Windows arrived recently. |
| Verification | Model verdict **plus an independent refutation session** for high and critical findings. | Findings re-checked in a separate session before reporting. |
| Secrets sent to the model | Redacted before every model call, report and console view. | Not documented as a guarantee. |
| Repo config redirecting your key | Blocked: project config cannot set provider, base URL or key variable. | Some settings are protected from project override (for example analytics and execution profile). |
| Hallucinated dependencies | Registry existence check for direct dependencies, plus brand-new package and typosquat checks. | Malicious packages and advisories; hallucination check not documented. |
| MCP client configs | Audits repo and user MCP configs (unpinned `npx -y`, plaintext secrets, HTTP remotes, `/`-rooted filesystem servers, auto-approve, risky combinations), plus hooks, editor tasks and instruction files. | Audits MCP servers and AI coding tool configuration. |
| Claude Code | Native plugin where Claude itself is the verifier, so no second API key. | Separate CLI and web console. |
| Red-team verdicts | Canary and marker checks first; judge only where judgment is needed; no judge means `uncertain`, never `confirmed`. | Honeypot, canary and judge based, with calibration and voting. |

## What 0security has that NEMESIS does not (yet)

Being clear about this matters more than a long feature list:

- **Binary analysis** (0verse): proof-of-vulnerability for compiled programs with Ghidra, angr and AFL++. NEMESIS reads source only.
- **A full taint-tracking engine** (Foxguard, Rust, with Semgrep compatibility). NEMESIS follows request input through variables, helpers and imports in five languages, but without a real parser: callbacks stored in objects, dynamic dispatch and framework injection stay with the model. You can also run Semgrep and bring the report in with `nemesis import`.
- **Kali VM workbench and executed proofs of concept** in a container. NEMESIS describes exploits; it does not run them.
- **Live pentesting with a browser** against running web apps.
- **Server mode for teams**: shared findings server, OIDC/SAML/SCIM, RBAC, high availability on PostgreSQL, signed evidence bundles. NEMESIS keeps triage in a committed `suppressions.json`.
- **Bigger red-team library**: 105 strategies, hundreds of generators, dataset imports, prompt management, regression baselines with judge calibration, OTLP export.
- **Published benchmarks** (XBOW, AgentDojo) and a research record of real CVEs.
- **CI templates beyond GitHub** (GitLab, Bitbucket, Jenkins, Azure). NEMESIS runs anywhere Node runs and emits SARIF and JUnit, but ships only a GitHub Action today.

## Choosing

Pick NEMESIS if you want something you can audit in an afternoon, run on any laptop including Windows, drop into a pull request workflow or Claude Code, and trust not to phone home.

Pick 0security if you need binary analysis, executed exploits, an enterprise findings server or its larger red-team suite.

Both are open source; nothing stops you running both.
