# Security policy

## Reporting a vulnerability in NEMESIS

Please do not open a public issue for security problems.

Use GitHub's private vulnerability reporting on this repository (Security tab → Report a vulnerability), or email **aijacob@oldport.ae** with:

- what you found and its impact
- steps to reproduce, ideally a minimal repository or command
- the NEMESIS version (`nemesis --version`), Node version and OS

You will get an acknowledgement within 3 working days. Fixes for confirmed issues are released as soon as they are ready, and reporters are credited unless they prefer otherwise.

## In scope

- Code execution, file writes outside the scanned repository, or network access outside the allowlist caused by scanning a malicious repository
- Ways for repository content to change verdicts, escape the untrusted-data boundary, or make `nemesis fix` write protected paths
- Secrets reaching a model provider, a report or the console without redaction
- Bypasses of the local console's token, Host, Origin or CSP protections
- Anything that makes NEMESIS send data anywhere you did not configure

## Out of scope

- Findings NEMESIS misses or false positives (open a normal issue)
- Behaviour of the model provider you connect
- Red-team command targets run with `isolation: "none"`, which you opt into

## Design principles

NEMESIS has zero runtime dependencies and no telemetry. Every outbound request passes one allowlist (`src/util/net.js`), every subprocess runs without a shell except your own test command (`src/util/proc.js`), and repository content is always treated as untrusted input.
