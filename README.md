<p align="center"><img src="assets/logo.svg" width="160" alt="Killchain logo"></p>

<h1 align="center">Killchain</h1>

<p align="center">
  <!-- CI -->
  <a href="https://github.com/evandervecht/killchain/actions/workflows/ci.yml">
    <img alt="CI" src="https://img.shields.io/github/actions/workflow/status/evandervecht/killchain/ci.yml?branch=main&label=CI&style=for-the-badge">
  </a>
  <!-- License -->
  <a href="#license">
    <img alt="License" src="https://img.shields.io/badge/license-MIT%20%2B%20CC--BY--SA--4.0-009688.svg?style=for-the-badge">
  </a>
  <!-- Standard -->
  <a href="https://agentskills.io">
    <img alt="Agent Skills standard" src="https://img.shields.io/badge/standard-Agent%20Skills-009485?style=for-the-badge">
  </a>
</p>
<p align="center">
  <!-- Agents the skill runs in -->
  <img alt="Works with Claude Code" src="https://img.shields.io/badge/works%20with-Claude%20Code-D97757?logo=claude&logoColor=white&style=for-the-badge">
  <img alt="Works with Cursor" src="https://img.shields.io/badge/works%20with-Cursor-000000?style=for-the-badge">
  <img alt="Works with GitHub Copilot" src="https://img.shields.io/badge/works%20with-GitHub%20Copilot-4B5563?logo=githubcopilot&logoColor=white&style=for-the-badge">
</p>
<p align="center">
  <!-- Issues -->
  <a href="https://github.com/evandervecht/killchain/issues">
    <img alt="GitHub Issues" src="https://img.shields.io/github/issues/evandervecht/killchain?color=F44336&style=for-the-badge">
  </a>
  <!-- Stars -->
  <a href="https://github.com/evandervecht/killchain/stargazers">
    <img alt="GitHub Stars" src="https://img.shields.io/github/stars/evandervecht/killchain?color=FFEB3B&style=for-the-badge">
  </a>
  <!-- Forks -->
  <a href="https://github.com/evandervecht/killchain/network">
    <img alt="GitHub Forks" src="https://img.shields.io/github/forks/evandervecht/killchain?color=2196F3&style=for-the-badge">
  </a>
</p>
<p align="center">
  <!-- Coverage -->
  <img alt="592 checkpoints" src="https://img.shields.io/badge/checkpoints-592-3EC6E0.svg?style=for-the-badge">
  <img alt="15 languages" src="https://img.shields.io/badge/languages-15-3EC6E0.svg?style=for-the-badge">
  <img alt="26 frameworks" src="https://img.shields.io/badge/frameworks-26-3EC6E0.svg?style=for-the-badge">
  <img alt="16 compliance frameworks" src="https://img.shields.io/badge/compliance-16%20frameworks-3EC6E0.svg?style=for-the-badge">
</p>

A security auditor for your AI coding agent. The skill finds vulnerabilities in a codebase, has a second agent try to disprove each one, links what survives into attack chains and gives you a dashboard of the result. It covers 15 languages, 26 frameworks, 3 cloud providers, 4 CMS platforms and 2 mobile SDKs, plus Kubernetes, GitHub Actions, GraphQL and AI agents.

It is an [Agent Skill](https://agentskills.io), so it works in Claude Code, Cursor, GitHub Copilot and other agents that support the standard. Forked from [netresearch/security-audit-skill](https://github.com/netresearch/security-audit-skill), which focused on PHP and TYPO3.

The repository ships two skills: `killchain` for audits, and `killchain-vet`, a small one that vets an agent skill or MCP server before you install it. Install either or both.

<p align="center"><img src="assets/dashboard.png" alt="Findings dashboard with verdict counts, two attack chains shown step by step, a NIS2 compliance view with the controls that have findings, and a filterable list of findings including an unpinned MCP server and disabled post-quantum TLS"></p>
<p align="center"><sub>Demo data.</sub></p>

## What it does

- **Detects the stack** and loads only the references that match it, from 98 reference guides.
- **Scans with 592 checkpoints:** 547 regex checks and 45 review prompts, backed by 596 vulnerable and safe test fixtures.
- **Hunts in parallel:** one agent per area of the project (each service, access control, secrets and dependencies, IaC and CI). Without subagents it reviews the areas one by one.
- **Verifies every finding:** a fresh agent tries to disprove each candidate. Only what survives is `confirmed`; the rest is `unproven`, `hardening` or `refuted`.
- **Scores what is confirmed** with CVSS v4.0.
- **Links attack chains:** findings where one gives the attacker what the next one needs, such as a read bug plus a stored XSS becoming an account takeover.
- **Builds a dashboard:** one HTML file with the verdict counts, the chains step by step and a filterable list of findings. It loads nothing from the network. It also exports SARIF.
- **Checks dependencies in a sandbox:** installs packages in a locked-down Docker container and watches what they do during install.
- **Looks up known CVEs** for findings and dependencies through NVD and OSV.
- **Maps to compliance:** SOC 2, ISO 27001, PCI DSS, HIPAA, GDPR, NIST CSF, NIST SP 800-53, CIS Controls, the EU AI Act, NIS2, DORA, the Cyber Resilience Act, ISO 42001, ISO 27701, BIO and NEN 7510. `/killchain compliance <framework>` shows the audit per control: controls with findings, controls whose checks found nothing, and controls code scanning cannot cover. You can load your own framework as a Markdown table or a JSON file. The result is evidence for an assessment, not a certification.
- **Covers deep bug classes:** resource exhaustion, protocols and RPC (request smuggling, gRPC, brokers, webhooks), tenant isolation and data lifecycle, unsafe code and local IPC.
- **Checks dependency health:** optional lookup of abandoned, deprecated and relicensed packages through the isitdeadyet.dev MCP server (paid plan).
- **Audits a repository by URL:** clones it and reads it without building or running anything.
- **Vets agent skills and MCP servers** for prompt injection, tool poisoning, hidden instructions and data exfiltration, before you install them. This is a separate skill, `killchain-vet`, so you can install it on its own.
- **Checks post-quantum readiness:** TLS configs that drop hybrid ML-KEM key exchange, and draft Kyber/Dilithium that should be FIPS 203/204/205.
- **Runs in your editor too:** MCP server, LSP server, VS Code extension and JetBrains plugin.

## Install

**With the Skills CLI:**

```sh
npx skills add https://github.com/evandervecht/killchain --skill killchain
npx skills add https://github.com/evandervecht/killchain --skill killchain-vet   # optional: vet skills and MCP servers
```

**From source:**

```sh
git clone https://github.com/evandervecht/killchain.git
```

The skill needs `grep`, `jq` and the `gh` CLI. The dashboard needs `uv` or Python 3.10 or newer; the skill uses `uv` when it finds it.

## Use

Ask your agent:

```
Audit this project for security vulnerabilities
Check the API endpoints for BOLA vulnerabilities
Score this vulnerability using CVSS v4.0
Audit this AI skill for prompt injection risks
```

Or use a mode:

```
/killchain                        # audit the current project
/killchain target <git url>       # clone another repository and audit it, without running its code
/killchain-vet skill <name>       # vet an installed agent skill: CLEAN, REVIEW or DANGEROUS (separate killchain-vet skill)
/killchain-vet skill owner/repo [name] # vet one before installing: also a GitHub URL, a .../tree/<ref>/<folder> URL or any git URL
/killchain-vet mcp <name|repo>    # the same for an MCP server: tool poisoning, rug pulls, exfiltration
/killchain compliance nis2,iso27001 # the audit as evidence per control; also your own framework as .md or .json
/killchain isitdeadyet            # dependency health through the isitdeadyet.dev MCP server
```

The `isitdeadyet` mode needs a paid [isitdeadyet.dev](https://isitdeadyet.dev) Pro plan and a personal token; without it the skill falls back to its own supply-chain checks.

Or run the scripts yourself:

```sh
./scripts/security-audit-dispatcher.sh /path/to/project                 # scan, stack auto-detected
./scripts/dependency-sandbox.sh pnpm-project ./pnpm-lock.yaml           # install dependencies in the sandbox
./skills/killchain/scripts/github-security-audit.sh owner/repo     # GitHub repository settings
./skills/killchain-vet/scripts/skill-scan.sh ~/.claude/skills/<skill>  # vet an agent skill or MCP server's source
uv run ./skills/killchain/scripts/dashboard.py findings.json       # build dashboard.html (python3 works too)
```

## Platform integration

Every audit writes `findings.json`; the dashboard is only a view of it. Three ways in:

1. **The file.** `findings.json` follows [findings.schema.json](skills/killchain/references/findings.schema.json) (JSON Schema 2020-12): findings with verdict, severity, CWE, CVSS, trace and fix, plus attack chains.
2. **SARIF.** `dashboard.py findings.json --sarif` also writes `findings.sarif` (SARIF 2.1.0) for GitHub code scanning, DefectDojo, Azure DevOps and other SARIF importers. Refuted records are left out; chains go in the run's `properties`.
   `--compliance nis2,./ours.json` adds a view per framework and `compliance/<framework>/<control>` tags to each SARIF result; a custom framework is a `.md` table or `.json` file ([format](skills/killchain/references/finding-verification.md#compliance-view)).
3. **HTTP.** The MCP server also speaks MCP over HTTP, so a platform can start scans:

   ```sh
   cd packages/mcp-server && npm ci && npm run build
   KILLCHAIN_TOKEN=$(openssl rand -hex 32) KILLCHAIN_ROOT=/srv/repos node dist/index.js --http
   curl -s http://127.0.0.1:8787/mcp \
     -H "Authorization: Bearer $KILLCHAIN_TOKEN" \
     -H "Content-Type: application/json" \
     -H "Accept: application/json, text/event-stream" \
     -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"security_scan","arguments":{"projectPath":"/srv/repos/app"}}}'
   ```

   Both headers above are required (406 without `Accept`); only POST is served, GET and DELETE return 405. It refuses to start without a token of 32+ characters or without `KILLCHAIN_ROOT`, listens on `127.0.0.1` unless `KILLCHAIN_HTTP_HOST` says otherwise (port: `KILLCHAIN_HTTP_PORT`, default 8787), and reads only inside `KILLCHAIN_ROOT`. Over HTTP the Docker `dependency_sandbox` tool is off. Put TLS in front of it (a reverse proxy) before you expose it beyond localhost.

   HTTP scans are the fast pattern pass: raw checkpoint hits (`checkpointId`, `severity`, `file`, `line`, `matchedText`) with no verification, verdicts or chains. Only a full `/killchain` audit produces `findings.json` and SARIF. `matchedText` is the matched source line, so a token holder can read code under `KILLCHAIN_ROOT`: treat the token like read access to those repos.

## Documentation

- **Using it:** [Usage](docs/USAGE.md) · [Dependency sandbox](docs/dependency-sandbox.md) · [Editor setup](docs/editor-configs/)
- **Reference:** [Coverage](docs/COVERAGE.md) (every language, framework and platform) · [Finding verification, attack chains and the dashboard](skills/killchain/references/finding-verification.md)
- **How it works:** [Architecture](docs/ARCHITECTURE.md)
- **Contributing:** [Add a language or framework](docs/CONTRIBUTING-REFERENCES.md) · [Security policy](SECURITY.md)

## Compared with Cloudflare's security-audit skill

[cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) (MIT) is a six-phase audit skill with 11 domain hunting guides, a coverage ledger and a JSON report schema with two validators. It is language-agnostic: it has no per-language or per-framework guides and no regex checkpoints. Killchain's references were checked against its guides at commit `c1c8a8c` (September 2026):

| Cloudflare guide | Killchain references | Missing in Killchain |
|---|---|---|
| `AI-AND-LLM` | [llm-security](skills/killchain/references/llm-security.md), [agent-skill-scan](skills/killchain-vet/references/agent-skill-scan.md) | Nothing found |
| `CLIENT-SIDE` | [frontend-security](skills/killchain/references/frontend-security.md), [security-headers](skills/killchain/references/security-headers.md), the framework guides | Service workers, cross-site leaks |
| `CLOUD-AND-DEPLOYMENT` | [aws](skills/killchain/references/aws-security.md), [azure](skills/killchain/references/azure-security.md), [gcp](skills/killchain/references/gcp-security.md), [kubernetes](skills/killchain/references/kubernetes-security.md), [iac](skills/killchain/references/iac-security.md) | Nothing found |
| `SUPPLY-CHAIN-AND-RELEASE` | [supply-chain-security](skills/killchain/references/supply-chain-security.md), [ci-security-pipeline](skills/killchain/references/ci-security-pipeline.md), [github-actions-security](skills/killchain/references/github-actions-security.md) | Nothing found |
| `WEB-PROTOCOL-AND-AUTH` | [authentication-patterns](skills/killchain/references/authentication-patterns.md), [api-security](skills/killchain/references/api-security.md) | Request smuggling, SAML, passkeys |
| `DESKTOP-MOBILE-AND-LOCAL-IPC` | [android](skills/killchain/references/android-sdk-security.md), [ios](skills/killchain/references/ios-sdk-security.md), [flutter](skills/killchain/references/flutter-security.md) | Desktop apps (Electron), local IPC |
| `RESOURCE-EXHAUSTION-AND-AVAILABILITY` | ReDoS and size limits, spread over the language guides | A guide of its own |
| `PROTOCOLS-RPC-AND-MESSAGING` | [graphql-security](skills/killchain/references/graphql-security.md); gRPC only in passing | RPC and message brokers |
| `DATA-ISOLATION-AND-LIFECYCLE` | Tenant checks only in passing | Tenant isolation, backup, deletion |
| `MEMORY-SAFETY-AND-BINARY` | [rust](skills/killchain/references/rust-security-features.md), [cwe-top25](skills/killchain/references/cwe-top25.md) | C and C++ memory safety, kernel |
| `RECONNAISSANCE`, `HUNTING`, `VALIDATION-AND-REPORTING` | [stack-detection](skills/killchain/references/stack-detection.md), [finding-verification](skills/killchain/references/finding-verification.md) | Coverage ledger |

The gaps are on the roadmap below. Killchain adds what Cloudflare's skill leaves out: guides per language and framework, regex checkpoints with test fixtures, and editor integrations.

## Roadmap

**Maybe later**, still being thought through:

- **Smaller loads:** one checkpoint file per stack, and each long reference split into a short hunting guide and a longer fixing guide.
- **A coverage list:** what an audit checked, what it skipped and why.
- **More domains:** request smuggling, SAML and passkeys, service workers and cross-site leaks, desktop apps and local IPC, tenant isolation and data lifecycle, RPC and message brokers, resource exhaustion, C and C++ memory safety.

**Not planned:**

- **Attacking live systems:** the skill reads source and runs local checks. Apart from passive header, TLS and CORS checks, it does not touch deployed services.

## License

| Component | License |
|---|---|
| Code (scripts, workflows, TypeScript/Kotlin packages, configs) | [MIT](LICENSE-MIT) |
| Content (skill definitions, checkpoints, references, docs, evals) | [CC-BY-SA-4.0](LICENSE-CC-BY-SA-4.0) |

## Credits

Forked from [netresearch/security-audit-skill](https://github.com/netresearch/security-audit-skill) by [Netresearch DTT GmbH](https://www.netresearch.de). Extended and maintained by [E van der Vecht](https://github.com/evandervecht).

References compared against [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) by Cloudflare, Inc.
