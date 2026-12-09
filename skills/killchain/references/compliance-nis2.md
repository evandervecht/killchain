# NIS2 Compliance Mapping (Cybersecurity Risk-Management Measures and Reporting)

Maps the NIS2 Directive, Article 21(2) points (a) to (j) and Article 23, to killchain checkpoints and features. Where the Commission Implementing Regulation (EU) 2024/2690 adds concrete technical measures, the relevant Annex section is named. Use this reference when auditing an application or platform run by an essential or important entity. Checkpoint IDs are static analysis checkpoints defined in checkpoints.yaml; the reference files named are in this directory.

**Directive:** Directive (EU) 2022/2555 (NIS 2), https://eur-lex.europa.eu/eli/dir/2022/2555/oj
**Implementing act:** Commission Implementing Regulation (EU) 2024/2690 of 17 October 2024, https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
**Focus:** Article 21(2)(a)-(j) risk-management measures, Article 23 incident reporting, Annex of Regulation 2024/2690
**Verified against:** the Official Journal text of both acts (EUR-Lex pages refuse automated fetching; the text was read from the Publications Office copy of the same CELEX documents)

**Legend:**
- **Full** -- Checkpoints give automated evidence sufficient for the measure.
- **Partial** -- Checkpoints cover part of the measure; manual or procedural evidence is also required.
- **Supporting** -- Checkpoints give supplementary evidence but do not address the measure directly.
- **N/A** -- No meaningful mapping to code scanning.

---

## Who is in scope and key dates

- **Scope (Art. 2):** public or private entities of a type listed in Annex I or II that are medium-sized or larger and provide services in the Union; some entity types (for example DNS service providers, TLD registries, trust service providers) are in scope regardless of size. Whether an organisation is "essential" or "important" is a national-law and Annex question, not something a scanner decides.
- **Transposition (Art. 41):** Member States had to adopt and publish measures by **17 October 2024** and apply them from **18 October 2024**. NIS2 is a directive: the binding obligations are in each national law, which may add measures (Art. 21(1) sets a minimum).
- **Regulation 2024/2690:** applies to DNS service providers, TLD name registries, cloud computing service providers, data centre service providers, content delivery network providers, managed service providers, managed security service providers, online marketplaces, online search engines, social networking platforms and trust service providers. It entered into force on the twentieth day after publication in the Official Journal. For other entities it is a useful benchmark, not a requirement.
- **Management duty (Art. 20):** management bodies approve and oversee the Article 21 measures and can be held liable. Outside scanner scope.

---

## Article 21(2) -- Minimum Risk-Management Measures

Article 21(1) requires appropriate and proportionate technical, operational and organisational measures. Article 21(2) lists the minimum content. Most points are organisational; the code-level evidence is concentrated in (d), (e), (h) and (i)/(j).

| 21(2) | Measure | Related Checkpoints / Features | Coverage |
|---|---|---|---|
| (a) | Policies on risk analysis and information system security | CVSS v4.0 scoring (cvss-scoring.md), CWE Top 25 and OWASP mapping (cwe-top25.md, owasp-top10.md), severity and attack-chain output in findings.json | **Supporting** -- findings feed a risk analysis; the policy itself is organisational |
| (b) | Incident handling | supply-chain-incident-response.md (response runbook for a compromised dependency), SA-SEC-01 through SA-SEC-03 (leaked keys that trigger incidents), SA-48 (log forgery) | **Supporting** -- detection of causes, not a handling process |
| (c) | Business continuity, backup management, disaster recovery, crisis management | resource-exhaustion.md and SA-LLM-29, SA-API-03, SA-AI-LLM-09 (availability under load), SA-AWS-10 (key rotation) | **Supporting** -- availability weaknesses only; backups and DR are **N/A** |
| (d) | Supply chain security, including direct suppliers | SA-SC-01, SA-SC-02 (lockfile, wildcard versions), SA-DEP-01, SA-DEP-02 (update and vulnerability scanning in CI), SA-GHA-03 (unpinned third-party actions), SA-GHA-08 (pipe to shell in CI), SA-IAC-04, SA-KUBE-07 (unpinned images), SA-AI-04 (unpinned MCP servers), SA-AI-LLM-05; supply-chain-security.md, dependency sandbox (`scripts/dependency-sandbox.sh`), `/killchain-vet skill` and `/killchain-vet mcp` vetting, `/killchain isitdeadyet` (abandoned or relicensed packages) | **Partial** -- strong on technical supplier risk (components, build pipeline); supplier contracts and 21(3) supplier assessments are organisational |
| (e) | Security in acquisition, development and maintenance, including vulnerability handling and disclosure | Whole checkpoint suite (injection, auth, deserialization, per-framework checks), SA-SAST-02 (semgrep in CI), SA-DEP-02, SA-DEP-03 (gitleaks), SA-01, SA-SP-01, SA-SP-02 (SECURITY.md and reporting instructions), SARIF export (`dashboard.py --sarif`), CVE data (cve-database.md, cve-patterns.md) | **Full** for secure-code evidence; **Partial** for vulnerability handling (the disclosure policy is only checked for existence) |
| (f) | Policies and procedures to assess effectiveness of the measures | A repeatable scan with findings.json and the dashboard gives a dated baseline to compare against; ci-security-pipeline.md | **Supporting** -- evidence of one test type; effectiveness assessment is broader |
| (g) | Basic cyber hygiene and cybersecurity training | SA-IAC-01 (non-root), SA-KUBE-04, patch and update checks (SA-DEP-01) | **Supporting** -- hygiene of the codebase and its pipeline; training is **N/A** |
| (h) | Policies and procedures on the use of cryptography and encryption | SA-LLM-23 (cryptographic practices), SA-LLM-39 (post-quantum readiness), weak hash and cipher checks (SA-PY-09, SA-PY-10, SA-NODE-12, SA-JAVA-08, SA-JAVA-10, SA-CS-06, SA-KT-08), TLS validation (SA-GO-06, SA-GO-11, SA-KT-04, SA-DART-02), SA-AWS-10, SA-GCP-09; cryptography-guide.md, api-key-encryption.md | **Partial** -- algorithm and TLS misuse is detected; the policy and key lifecycle are organisational |
| (i) | Human resources security, access control policies, asset management | Access control: SA-LLM-28, SA-LLM-31, SA-LLM-38, SA-API-01, SA-API-04, SA-AWS-01 through SA-AWS-04, SA-GCP-01, SA-AZURE-01, authentication-patterns.md; tenant-isolation.md. Asset inventory: dependency inventory only | **Partial** for access control in code and cloud config; HR security is **N/A** |
| (j) | Multi-factor or continuous authentication, secured communications, secured emergency communications | SA-AWS-02 (AssumeRole without MFA condition), SA-EXPRESS-05 (rate limiting on auth), SA-LLM-33, SA-LLM-35 (JWT, constant-time compare), authentication-patterns.md, protocols-and-rpc.md | **Supporting** -- checks how authentication is implemented; whether MFA is deployed is not visible in code |

### Article 21(3) -- Supplier-Specific Considerations

Entities must weigh each direct supplier's vulnerabilities, the quality of their products, their cybersecurity practices and their secure development procedures. killchain supports the product-quality half: dependency vulnerability scanning, `/killchain-vet skill`, `/killchain-vet mcp` and `/killchain isitdeadyet` give per-component evidence. Supplier questionnaires and audits are **N/A**.

### Article 21(4) -- Corrective Measures

Non-compliance must be corrected without undue delay. findings.json (severity, CVSS, location, fix per finding) is the tracking input; the remediation process is organisational (**Supporting**).

---

## Regulation 2024/2690 -- Concrete Measures

The Annex is numbered by Article 21(2) point. Sections where a code scanner adds evidence:

| Annex section | Concrete measure | Related Checkpoints / Features | Coverage |
|---|---|---|---|
| 6.1 | Security in acquisition of ICT services and products | supply-chain-security.md, SA-DEP-01, SA-DEP-02, dependency sandbox | **Partial** |
| 6.2 | Secure development life cycle: rules for secure development, security testing in the life cycle, test data handling | Whole suite, SA-SAST-02, ci-security-pipeline.md; test data handling is manual | **Partial** |
| 6.3, 6.4 | Configuration management and change management | iac-security.md, kubernetes-security.md, SA-IAC-01 through SA-IAC-10, SA-KUBE-01 through SA-KUBE-08, SA-GHA-01 through SA-GHA-08 (pipeline integrity) | **Partial** |
| 6.5 | Security testing policy and documented test methodology | A killchain run with findings.json (location, severity and CVSS per finding, scan date and commit) | **Partial** -- evidence of tests, not the policy |
| 6.6 | Security patch management: patches applied in reasonable time, from trusted sources, integrity-checked | SA-DEP-01, SA-DEP-02, SA-SC-01, SA-GHA-03, SA-GHA-08 | **Partial** |
| 6.7, 6.8 | Network security and segmentation | SA-AWS-09, SA-IAC-08, SA-IAC-09, SA-KUBE-05, SA-GCP-03, protocols-and-rpc.md | **Partial** |
| 6.9 | Protection against malicious and unauthorised software | `/killchain-vet skill` and `/killchain-vet mcp` vetting, SA-GHA-08, SA-AI-03 | **Supporting** |
| 6.10 | Vulnerability handling and disclosure: monitor sources, scan at planned intervals and record evidence, address critical ones without undue delay | CVE enrichment (cve-database.md), SA-DEP-02, scan output as recorded evidence, SA-SP-01 | **Partial** |
| 3.2 | Monitoring and logging (authentication events, privileged access, log protection) | security-logging.md, SA-48, SA-AWS-11, SA-GCP-10, SA-GO-09 | **Partial** -- code and cloud log configuration only |
| 9 | Cryptography policy | As 21(2)(h) | **Partial** |
| 11 | Access control, privileged accounts, authentication, MFA | As 21(2)(i), (j) | **Partial** |
| 1, 2, 3.1, 3.3 to 3.6, 4, 5.1 to 5.2, 7, 8, 10, 12 | Security policy, risk management, incident handling process, continuity, supplier policy, effectiveness assessment, training, HR, asset classification | None | **N/A** -- organisational |

---

## Article 23 -- Reporting Obligations

Significant incidents (Art. 23(3): severe operational disruption or financial loss, or considerable damage to other persons) must be notified to the CSIRT or competent authority: an early warning within 24 hours of becoming aware, an incident notification within 72 hours, an intermediate report on request, and a final report not later than one month after the notification (Art. 23(4)). Trust service providers have a 24-hour deadline for the notification as well.

| Requirement | Related Checkpoints / Features | Coverage |
|---|---|---|
| Detect that an incident occurred | security-logging.md, SA-48, SA-AWS-11 | **Supporting** -- logging prerequisites only |
| Triage a compromised dependency or leaked secret | supply-chain-incident-response.md, SA-SEC-01 through SA-SEC-04, SA-DEP-03 | **Supporting** -- response guidance |
| Early warning, notification and final report content | None | **N/A** -- killchain does not file or draft notifications; findings.json can supply root-cause detail for the final report |
| Notify recipients of affected services (Art. 23(1), 23(2)) | None | **N/A** |

---

## Coverage Summary

| Area | Coverage | Strongest evidence |
|---|---|---|
| 21(2)(e) development and maintenance | Full / Partial | Injection, auth and secrets checks, SAST and dependency scanning in CI |
| 21(2)(d) supply chain | Partial | Lockfiles, pinning, dependency CVEs, skill/MCP vetting, isitdeadyet |
| 21(2)(h) cryptography | Partial | Weak algorithm, TLS and key-handling checks |
| 21(2)(i), (j) access control and authentication | Partial / Supporting | Authorization and IAM checks |
| 21(2)(a), (b), (c), (f), (g) | Supporting | Risk scoring, incident-cause detection, availability weaknesses |
| Art. 23 reporting, Art. 20 governance | N/A | Organisational |

## Gaps

1. No SBOM generator of its own: automated-scanning.md documents `trivy fs --format cyclonedx` for producing one; the NIS2 text does not require an SBOM by name.
2. No asset inventory, backup, disaster recovery or crisis management evidence.
3. No check that MFA, encryption at rest or logging is actually enabled in a deployed environment (only the configuration in code).
4. No incident notification tooling or deadline tracking.
5. National transposition laws can add requirements not listed here (not verified per Member State).

## How to Use This in an Audit

1. Establish scope first: is the entity in Annex I or II, and under which national law? Ask for the national measures; they, not the Directive, bind the entity.
2. Run a full killchain scan with `findings.json` and keep the dashboard as dated evidence for 21(2)(e) and (f).
3. Cite the Annex 2024/2690 section for entity types it covers; for others use it as the benchmark for "appropriate and proportionate".
4. For 21(2)(d), also run `/killchain isitdeadyet` and vet third-party skills and MCP servers with `/killchain-vet skill` and `/killchain-vet mcp`.
5. List the N/A rows as open items for the compliance owner rather than reporting them as passed.

---

## Changelog

| Date | Version | Changes |
|---|---|---|
| 2026-12-09 | 1.0.0 | Initial NIS2 mapping: Art. 21(2)(a)-(j), Art. 23, Regulation 2024/2690 Annex |
