# Changelog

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
