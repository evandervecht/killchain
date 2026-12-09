# DORA Compliance Mapping (Digital Operational Resilience for the Financial Sector)

Maps DORA Chapter II (ICT risk management, Articles 5-16), Chapter III (incident management and reporting, Articles 17-23), Chapter IV (resilience testing, Articles 24-27) and Chapter V (ICT third-party risk, Articles 28-30) to killchain checkpoints and features. Where the RTS on the ICT risk management framework (Delegated Regulation (EU) 2024/1774) is concrete about code-level measures, the Article is named. Checkpoint IDs are static analysis checkpoints defined in checkpoints.yaml; the reference files named are in this directory.

**Regulation:** Regulation (EU) 2022/2554 (DORA), https://eur-lex.europa.eu/eli/reg/2022/2554/oj
**RTS:** Commission Delegated Regulation (EU) 2024/1774 of 13 March 2024, https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj
**Focus:** Articles 5-16, 17-23, 24-27, 28-30; RTS articles where concrete
**Verified against:** the Official Journal text of both acts (EUR-Lex pages refuse automated fetching; the text was read from the Publications Office copy of the same CELEX documents)

**Legend:**
- **Full** -- Checkpoints give automated evidence sufficient for the requirement.
- **Partial** -- Checkpoints cover part of the requirement; manual or procedural evidence is also required.
- **Supporting** -- Checkpoints give supplementary evidence but do not address the requirement directly.
- **N/A** -- No meaningful mapping to code scanning.

---

## Who is in scope and key dates

- **Scope (Art. 2):** financial entities (credit institutions, payment and e-money institutions, investment firms, insurers, crypto-asset service providers, trading venues, and others listed in Art. 2(1)). Many obligations are proportionate (Art. 4) and some are lighter for microenterprises or entities under the simplified framework (Art. 16). ICT third-party service providers are not directly bound by Chapters II to IV, but they are bound through the contract terms of Art. 30, and those designated critical fall under the Union oversight framework in Chapter V, Section II.
- **Application:** DORA applies from **17 January 2025** (last article of the Regulation).
- **RTS 2024/1774:** entered into force on the twentieth day after publication in the Official Journal; it specifies ICT risk management tools, methods, processes and policies and the simplified ICT risk management framework (per its title).
- Incident reporting time limits and templates are set in separate technical standards under Art. 20; they are not quoted here (not verified).

---

## Chapter II -- ICT Risk Management (Articles 5-16)

| Article | Requirement | Related Checkpoints / Features | Coverage |
|---|---|---|---|
| 5 | Governance and organisation, management body responsibility | None | **N/A** |
| 6 | ICT risk management framework (documented, reviewed at least yearly) | Scan output as evidence for the framework's technical controls; CVSS v4.0 scoring (cvss-scoring.md) | **Supporting** |
| 7 | ICT systems, protocols and tools (up-to-date, reliable, sufficient capacity) | resource-exhaustion.md, SA-LLM-29, SA-API-03, SA-AI-LLM-09 (capacity and unbounded consumption) | **Supporting** |
| 8 | Identification: inventory of ICT assets, sources of ICT risk, third-party dependencies, risk assessment of legacy systems | Dependency inventory from lockfiles (SA-SC-01), SA-DEP-02, `/killchain isitdeadyet` (abandoned or relicensed dependencies, an input to legacy-risk review) | **Partial** -- software components only, not hosts or business functions |
| 9(2), 9(3) | Security policies and tools: security of data transfer, protection against corruption and unauthorised access, data protected from processing risks | SA-LLM-23, SA-LLM-24, SA-LLM-30, input-validation.md, injection and deserialization checks across the suite, TLS checks (SA-GO-06, SA-GO-11, SA-KT-04) | **Partial** |
| 9(4)(a)-(c) | Information security policy, network and infrastructure management, access limited to what is needed | SA-AWS-01 through SA-AWS-04, SA-AWS-09, SA-GCP-01, SA-AZURE-01, SA-KUBE-01 through SA-KUBE-08, SA-LLM-28, SA-LLM-31, SA-LLM-38, SA-API-01, SA-API-04, tenant-isolation.md | **Partial** |
| 9(4)(d) | Strong authentication and protection of cryptographic keys | authentication-patterns.md, SA-LLM-33, SA-LLM-35, SA-SEC-01 through SA-SEC-04, SA-AWS-10, SA-GCP-02, cryptography-guide.md, api-key-encryption.md | **Partial** |
| 9(4)(e) | ICT change management for software, hardware, firmware and security parameters | SA-GHA-01 through SA-GHA-08 (CI/CD integrity), SA-IAC-04, SA-KUBE-07, iac-security.md, github-actions-security.md | **Supporting** -- pipeline and image hygiene, not change approval |
| 10 | Detection of anomalous activities, logging, multiple layers of control | security-logging.md, SA-48, SA-AWS-11, SA-GCP-10, SA-GO-09 | **Supporting** -- logging configuration and log-injection flaws only |
| 11 | Response and recovery, ICT business continuity policy | supply-chain-incident-response.md | **N/A** (response) / **Supporting** (supply-chain incidents) |
| 12 | Backup policies, restoration and recovery | None | **N/A** |
| 13 | Learning and evolving (post-incident review, gather vulnerability and threat information) | cve-database.md, cve-patterns.md, CVE enrichment of dependency findings | **Supporting** |
| 14 | Communication policies | None | **N/A** |
| 15, 16 | Harmonisation and simplified framework | RTS 2024/1774, below | see RTS |

### RTS 2024/1774 -- Concrete Code-Level Measures

| RTS Article | Measure | Related Checkpoints / Features | Coverage |
|---|---|---|---|
| 4 | ICT asset management policy | Dependency inventory only | **Supporting** |
| 6, 7 | Encryption and cryptographic controls; cryptographic key management | SA-LLM-23, SA-LLM-39 (post-quantum readiness), SA-PY-09, SA-JAVA-10, SA-KT-08, SA-AWS-10, cryptography-guide.md | **Partial** |
| 8 | Policies and procedures for ICT operations | None | **N/A** |
| 10 | Vulnerability and patch management: automated vulnerability scanning and assessment, trustworthy vulnerability sources, check that third-party providers handle and report vulnerabilities | SA-DEP-01, SA-DEP-02, SA-SAST-02, CVE enrichment, `scripts/dependency-sandbox.sh` | **Partial** -- scanning and sourcing; patch timelines and provider reporting are organisational |
| 12 | Logging | security-logging.md, SA-48, SA-AWS-11, SA-GCP-10 | **Partial** |
| 13, 14 | Network security management; securing information in transit | SA-AWS-09, SA-IAC-08, SA-IAC-09, SA-KUBE-05, protocols-and-rpc.md, TLS checks | **Partial** |
| 16 | ICT systems acquisition, development and maintenance: source code reviews covering static and dynamic testing, security testing of internet-exposed systems, testing of software packages no later than the integration phase, integrity of source code, non-production environments hold only anonymised or randomised data, open-source and third-party code analysed before production | Whole static suite (source code review), SA-SAST-02, SA-DEP-02, SA-DEP-03, SA-GHA-03 (source and pipeline integrity), supply-chain-security.md, `/killchain-vet skill` and `/killchain-vet mcp` for third-party agent tooling, dependency sandbox for open-source packages | **Partial to Full** for the static half of source code review; dynamic testing, production-data rules for test environments and the action-plan tracking are not covered |
| 17 | ICT change management | SA-GHA-01 through SA-GHA-08 | **Supporting** |
| 20, 21 | Identity management; access control | SA-LLM-28, SA-LLM-31, SA-LLM-38, SA-API-01, SA-API-04, SA-AWS-01, authentication-patterns.md | **Partial** |
| 22, 23 | ICT-related incident management policy and detection (Chapter III) | security-logging.md for log prerequisites | **N/A** (Supporting for logging) |
| 1-3, 5, 9, 15, 18, 19, 24-27 (and Title III simplified framework) | Risk profile, ICT risk management, asset procedure, capacity, project management, physical security, HR policy, business continuity, review report | None | **N/A** (the Title III security testing and development provisions reuse the same code-level evidence as Article 16) |

---

## Chapter III -- ICT-Related Incident Management, Classification and Reporting (Articles 17-23)

| Article | Requirement | Related Checkpoints / Features | Coverage |
|---|---|---|---|
| 17 | Incident management process: detect, record, classify, escalate | security-logging.md, SA-48 | **Supporting** |
| 18 | Classification of incidents and cyber threats | CVSS v4.0 scoring rates vulnerabilities, not incidents | **N/A** |
| 19 | Reporting of major ICT-related incidents (initial notification, intermediate report, final report once root cause analysis is complete) and voluntary notification of significant cyber threats | findings.json (root-cause detail for a final report) | **N/A** -- no notification tooling |
| 20-23 | Harmonised templates, centralisation, supervisory feedback, payment-related incidents | None | **N/A** |

---

## Chapter IV -- Digital Operational Resilience Testing (Articles 24-27)

| Article | Requirement | Related Checkpoints / Features | Coverage |
|---|---|---|---|
| 24 | Testing programme: risk-based, independent testers, prioritise and remedy issues, validate fixes, test all systems supporting critical or important functions at least yearly | A repeatable scan with findings.json and the verifier step (finding-verification.md) as one test type; ci-security-pipeline.md for recurring runs | **Partial** -- one test type; independence of the tester is the entity's call |
| 25(1) | Appropriate tests such as vulnerability assessments and scans, open source analyses, network security assessments, gap analyses, physical security reviews, source code reviews where feasible, penetration tests | Vulnerability scans, open-source analyses (dependency and CVE scanning), source code review (the static checkpoints) | **Full** for vulnerability scanning, open-source analysis and static source code review; **N/A** for physical, network and gap assessments, penetration tests |
| 25(2) | Central securities depositories and central counterparties: vulnerability assessment before any deployment of applications and infrastructure supporting critical functions | CI integration (ci-security-pipeline.md) | **Partial** |
| 26 | Threat-led penetration testing (TLPT) at least every 3 years for entities designated by competent authorities, on live production systems, with testers meeting Art. 27 | None | **N/A** -- TLPT is an adversary-emulation exercise; killchain findings can be given to the red team as prior knowledge but do not replace it |
| 27 | Requirements for testers | None | **N/A** |

---

## Chapter V -- ICT Third-Party Risk (Articles 28-30)

| Article | Requirement | Related Checkpoints / Features | Coverage |
|---|---|---|---|
| 28(1)-(2) | Manage ICT third-party risk as part of the risk framework, proportionate; strategy and policy | None | **N/A** |
| 28(3) | Register of information on all contractual arrangements with ICT third-party service providers | None (the dependency inventory lists software components, not contracts) | **N/A** |
| 28(4)-(8), 29 | Pre-contract assessment, concentration risk, exit strategies | `/killchain isitdeadyet` (abandoned or relicensed packages) informs exit planning for software dependencies | **Supporting** |
| 30 | Key contractual provisions (service descriptions, data locations, security requirements, incident assistance, access and audit rights, exit) | SA-AWS-01, SA-GCP-01, SA-AZURE-01 and the other cloud checks cover how the cloud service is configured, not the contract | **Supporting** |
| Technical side of third-party components | Open-source and vendor code is part of the supply chain | SA-SC-01, SA-SC-02, SA-DEP-01, SA-DEP-02, SA-GHA-03, SA-AI-04, supply-chain-security.md, dependency sandbox, `/killchain-vet skill`, `/killchain-vet mcp` | **Partial** -- evidence of component risk that feeds the Art. 28 assessment |

---

## Coverage Summary

| DORA area | Coverage | Strongest evidence |
|---|---|---|
| Art. 25(1) tests (scans, open source analysis, source code review) | Full / Partial | Static suite, dependency and CVE scanning |
| RTS Art. 16 secure development and code review | Partial | Static checks, CI pipeline integrity, third-party code vetting |
| RTS Art. 10 vulnerability and patch management | Partial | Dependency scanning, CVE enrichment |
| Art. 9 protection and prevention, RTS 6, 7, 20, 21 | Partial | Auth, crypto, TLS, IAM and cloud checks |
| Art. 8, 10, 13 identification, detection, learning | Supporting | Dependency inventory, logging checks |
| Art. 5, 11, 12, 14, 17-23, 26-30 | N/A or Supporting | Organisational, contractual or exercise-based |

## Gaps

1. No dynamic testing evidence (RTS Art. 16 asks for static and dynamic source code review).
2. No penetration testing, TLPT or red-team support.
3. No asset inventory beyond software dependencies, and no register of information (Art. 28(3)).
4. No incident classification or notification tooling; no backup or recovery evidence.
5. No SBOM generator of its own: automated-scanning.md documents `trivy fs --format cyclonedx`. DORA does not name an SBOM.
6. No check of contractual provisions with ICT third-party providers.

## How to Use This in an Audit

1. Confirm that the entity is a financial entity under Art. 2 and whether the simplified framework (Art. 16) applies; this changes which RTS Title applies.
2. Run a full scan with `findings.json`; keep the dashboard as dated evidence for Art. 25(1) and RTS Art. 10 and 16, and export SARIF (`dashboard.py --sarif`) into the entity's tooling if it tracks findings there.
3. For ICT third-party components run the dependency scan, `/killchain isitdeadyet` and, for agent tooling, `/killchain-vet skill` and `/killchain-vet mcp`; hand the results to the person who owns the Art. 28 assessment.
4. Report the N/A rows as open items for the ICT risk function; do not present a clean scan as DORA compliance.

---

## Changelog

| Date | Version | Changes |
|---|---|---|
| 2026-12-09 | 1.0.0 | Initial DORA mapping: Chapters II-V and RTS 2024/1774 |
