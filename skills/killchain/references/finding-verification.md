# Finding Verification

Every candidate finding is challenged by a reviewer whose job is to prove it wrong. Only candidates that survive are reported as vulnerabilities. Scanner hits, checkpoint matches and LLM reviews are all *candidates* until they pass this step.

## Why

Pattern scanners and single-pass reviews over-report. A `grep` hit on `eval(` says nothing about whether an attacker controls the argument. A reviewer that already believes a finding tends to confirm it. Separating "find" from "verify", and giving the verifier the opposite goal, removes most false positives at a small cost in tokens.

## Pipeline

1. **Collect.** Gather candidates from `scripts/security-audit-dispatcher.sh`, mechanical checkpoints, `llm_reviews` prompts and the hunters (see Multi-agent run).
2. **Triage (mechanical, no LLM).** Drop or group before spending tokens:
   - Hits in test fixtures, eval directories, vendored code, generated code, docs and examples. List them as excluded, do not verify.
   - Duplicates: same sink, same root cause. Keep one candidate and list the other locations.
   - Pure hygiene hits (missing header, unpinned action) that need no data-flow argument. Report them as `hardening` directly.
3. **Verify.** Each remaining candidate goes to a verifier (see below).
4. **Score.** CVSS (`cvss-scoring.md`) and a severity only for `confirmed` findings. `unproven` findings get no score.
5. **Chain.** Link verified findings into attack chains (see Attack chains).
6. **Report.** Chains first, then group by verdict. Confirmed first.
7. **Dashboard.** Write `findings.json` and build `dashboard.html` (see findings.json and dashboard).

## Multi-agent run

Use this when the agent can start subagents. One parent coordinates; it is the only one that writes files and the only one that sees every result.

1. **Split into areas.** One area per service or detected stack, plus one each for access control, secrets and dependencies, and IaC/CI where the project has them. An area is a set of paths plus the references that match it. Keep it to eight hunters at most; merge small areas.
2. **Hunt in parallel.** Start all hunters in one batch with the hunter prompt below. Give each its own paths, the scanner and checkpoint hits inside those paths, and the entry points found during detection. Hunters do not see each other's results.
3. **Triage** in the parent. Hunters overlap; merge candidates with the same sink and root cause.
4. **Verify in parallel.** One fresh verifier per candidate (low severity: up to five per verifier, same file). A verifier never checks a candidate from its own context, and gets the claim only.
5. **Chain, report and build the dashboard** in the parent.

Without subagents, do the same steps in sequence: finish hunting every area before verifying anything.

```text
You are hunting for security vulnerabilities in one area of a project. Report candidates only;
someone else will verify them, so do not argue for them.

Area: {name}
Paths: {paths}
References to read: {reference files}
Scanner and checkpoint hits in these paths: {hits}
Entry points and callers: {from detection}

Read the code, not only the hits. Follow input from each entry point to where it is used.
Do not edit files or run the project.

Return a list, one entry per candidate:
- class: bug class and CWE
- sink: file:line
- source: where attacker input is said to come from
- checkpoint: the checkpoint id, if one matched
```

## Verdicts

| Verdict | Meaning | Reported as |
|---|---|---|
| `confirmed` | Complete source-to-sink trace with file:line evidence, no effective control on the path, concrete impact | Vulnerability, with CVSS score |
| `unproven` | Plausible, but one specific fact could not be established from the code (runtime config, upstream caller, deployment) | Open question, with the exact fact to check. No score |
| `refuted` | The verifier found the control, dead path or missing precondition that defeats it | Listed briefly with the reason, so reruns do not re-raise it |
| `hardening` | A missing secondary control, where another layer already blocks the attack, or a hygiene issue | Recommendation, not a vulnerability |

Do not upgrade `unproven` to `confirmed` because the bug class is common or the code "looks risky".

## Verifier independence

- **Fresh context.** Run the verifier as a separate subagent when the agent supports it. Otherwise run it as a separate pass after all detection is finished, and state the refutation goal explicitly.
- **Claim, not argument.** Give the verifier the claim (location, bug class, alleged source and sink) and repository access. Do not pass the detector's reasoning, confidence or severity guess; they anchor the verifier.
- **Never self-verify.** The agent or pass that raised a candidate does not decide its verdict.

## Refutation checklist

The verifier works through these in order and stops at the first one that defeats the claim.

1. **Reachability.** Is the code reachable from an entry point in a shipped build? Look for dead code, feature flags that are off, debug-only routes and test helpers.
2. **Attacker control.** Trace the value backwards from the sink. Does it originate from a request, file, message, environment or other input an attacker can influence? Constants, config set by operators and server-generated IDs are not attacker-controlled.
3. **Controls on the path.** Look for validation, allow-lists, type coercion, parameterisation, framework auto-escaping, ORM binding, authorization checks and middleware that run before the sink. Read the framework reference for the stack (for example `django-security.md`) to know which defaults protect.
4. **Context match.** Is the control right for this sink? HTML escaping does not protect a SQL query or a shell argument; a URL allow-list checked before a redirect does not protect a later fetch.
5. **Preconditions.** What must the attacker already have (account, role, network position, user interaction)? If the precondition already grants the impact, the finding adds nothing.
6. **Impact.** State what the attacker gains in one sentence: read another tenant's data, execute a command, forge a session. "Could be dangerous" is not an impact.
7. **Layering.** If another layer blocks the attack outright, the verdict is `hardening`, not `confirmed`.

If every step holds, the verdict is `confirmed`. If a step cannot be answered from the code, the verdict is `unproven` and the open fact is that step's question.

## Verifier prompt

Use this template once per candidate (or per small group of low-severity candidates in one file).

```text
You are verifying a candidate security finding. Your goal is to DISPROVE it.
Assume it is a false positive until the code proves otherwise.

Candidate:
- ID: {id}
- Class: {bug class, e.g. SQL injection, CWE-89}
- Sink: {file}:{line}
- Alleged source: {where attacker input is said to come from}

Work through the refutation checklist in references/finding-verification.md.
Read the actual code. Cite file:line for every step of the trace.

Return exactly:
- verdict: confirmed | unproven | refuted | hardening
- trace: ordered list of file:line steps from source to sink (confirmed only)
- defeated_by: the check that defeats the claim, with file:line (refuted/hardening only)
- open_fact: the one fact still unknown (unproven only)
- impact: one sentence (confirmed only)
- preconditions: what the attacker needs (confirmed only)
```

## Finding record

Record each verified candidate in this shape, in the report or as JSON next to it.

```json
{
  "id": "SA-PY-03-001",
  "checkpoint": "SA-PY-03",
  "class": "Command injection",
  "cwe": "CWE-78",
  "verdict": "confirmed",
  "severity": "high",
  "location": "app/tasks/export.py:88",
  "trace": [
    "app/api/export.py:41 request.args['fmt'] read into fmt",
    "app/api/export.py:47 fmt passed to run_export(fmt)",
    "app/tasks/export.py:88 subprocess.run(f'convert --to {fmt} ...', shell=True)"
  ],
  "preconditions": "Authenticated user, any role",
  "impact": "Runs arbitrary shell commands as the worker service account",
  "cvss": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
  "fix": "Validate fmt against an allow-list and call subprocess.run with an argument list"
}
```

`severity` is `critical`, `high`, `medium` or `low`, taken from the CVSS score (9.0+, 7.0+, 4.0+, below 4.0). Only `confirmed` records have one.

For `refuted` and `hardening`, keep `id`, `class`, `location`, `verdict` and `defeated_by`. For `unproven`, keep `id`, `class`, `location`, `verdict` and `open_fact`.

## Attack chains

Single findings understate risk when they combine: a medium read bug that exposes a field, plus a medium stored XSS in that field, can be an account takeover. After verification, the parent looks for those links.

- **Build chains only from verified records.** `confirmed`, `unproven` and `hardening` records can be steps. `refuted` records and raw candidates cannot.
- **Every link must hold.** Step N's impact has to give the attacker exactly what step N+1's preconditions require. If you cannot state that in one sentence, there is no chain.
- **At least two steps.** A single finding is not a chain.
- **Severity is for the end result,** set like a finding's severity. The CVSS scores of the individual findings do not change.
- **A chain is only as proven as its weakest step.** If any step is not `confirmed`, the dashboard labels the chain `potential`.

```json
{
  "id": "CH-1",
  "title": "Customer to admin session",
  "severity": "critical",
  "steps": ["SA-API-01-001", "SA-JS-06-001"],
  "impact": "Any customer takes over an admin session"
}
```

## findings.json and dashboard

For a full audit, write every record and chain to one file:

```json
{
  "target": "acme-shop",
  "date": "2026-11-11",
  "commit": "8560c26",
  "findings": [],
  "chains": []
}
```

`findings` holds finding records in the shape above, all four verdicts. `chains` may be empty. Then build the dashboard:

```bash
uv run scripts/dashboard.py findings.json     # writes dashboard.html next to it; without uv: python3 scripts/dashboard.py findings.json
```

The script checks the file first (required fields, known verdicts, chain steps that exist and are not refuted) and stops with the errors if it is wrong. `findings.schema.json` holds the same field rules (required fields, verdicts, severities, `CWE-n`, `CVSS:4.0/` vectors) for platforms that read the file; only the chain-step and duplicate-id checks are the script's alone. `location` is `file:line`, `file:line-end` or `file:line:col`. `--sarif` also writes `findings.sarif` (SARIF 2.1.0) next to `findings.json`: refuted records are left out, confirmed ones map severity to the SARIF level and `security-severity`, and the chains go in the run's `properties`. The dashboard is one HTML file with no external resources: verdict counts, attack chains step by step, and a filterable list of findings.

### Compliance view

`--compliance nis2,iso27001,./ours.md` adds one section per framework with three lists: controls with findings, controls whose mapped checks found nothing in this audit, and controls code scanning cannot cover. A finding matches a control when its `checkpoint` (or its id without the `-NNN`) is in the control's checks, or when its `controls` field names the control (shown as suggested). SARIF results get `compliance/<framework>/<control>` tags. It is evidence for an assessment, not a certification.

A bare name loads `references/compliance-<name>.md`. A path loads the user's own framework:

- **Markdown**, the same shape as the built-in files. Every table row is a control: the control in the first cell, its title in the second when the row has four or more cells, checkpoint ids anywhere in the row (`SA-04 to SA-06` expands), coverage in bold (`**Full**`, `**Partial**`, `**Supporting**`, `**N/A**`). A row with no checkpoint ids, or coverage `N/A`, `None` or `Procedural`, is not covered by code scanning. `#` headings become sections.

  ```markdown
  # Our security baseline
  ## Access
  | Control | Title | Checks | Coverage |
  |---|---|---|---|
  | SEC-1 | Object-level authorisation | SA-API-01, SA-API-05 | **Full** |
  | SEC-2 | Access review | N/A | **N/A** |
  ```

- **JSON**, `{"title": ..., "controls": [...]}`; each control has `control` and `checkpoints` (may be empty), and optionally `title`, `section` and `coverage`:

  ```json
  {"title": "Our security baseline", "controls": [
    {"control": "SEC-1", "title": "Object-level authorisation", "section": "Access", "checkpoints": ["SA-API-01", "SA-API-05"], "coverage": "Full"},
    {"control": "SEC-2", "title": "Access review", "checkpoints": []}
  ]}
  ```

The framework's name in `controls` and in the tags is the file name without its extension (and without `compliance-` for a built-in).

Write both files to `~/security-audit-reports/<project>/`. Put them inside the audited repository only when the user asks, and then remind them not to commit a list of open vulnerabilities.

## Cost control

- Triage first; most scanner noise disappears without an LLM.
- Verify every high and critical candidate on its own.
- Batch low-severity candidates by file, at most five per verifier.
- If the budget runs out, report unverified candidates as `unproven` with `open_fact: not verified`, never as `confirmed`.

## Reruns

Keep the previous report's records. On a rerun, skip `refuted` candidates whose code is unchanged (compare the file at the cited lines), and re-verify `unproven` ones first: they are the cheapest place to gain confidence.
