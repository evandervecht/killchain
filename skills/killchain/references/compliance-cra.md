# Cyber Resilience Act Compliance Mapping (Products With Digital Elements)

Maps the Cyber Resilience Act (CRA), Annex I Part I (essential cybersecurity requirements for products) and Part II (vulnerability handling requirements), plus the Article 14 reporting obligations, to killchain checkpoints and features. Of the three EU references in this directory it is the closest fit for a code scanner: Annex I is written about the product itself. Checkpoint IDs are static analysis checkpoints defined in checkpoints.yaml; the reference files named are in this directory.

**Regulation:** Regulation (EU) 2024/2847 (Cyber Resilience Act), https://eur-lex.europa.eu/eli/reg/2024/2847/oj
**Focus:** Annex I Part I points (1) and (2)(a)-(m), Annex I Part II points (1)-(8), Article 13 (manufacturer obligations), Article 14 (reporting), Article 71 (application)
**Verified against:** the Official Journal text (published 20 November 2024; EUR-Lex pages refuse automated fetching, so the text was read from the Publications Office copy of the same CELEX document)

**Legend:**
- **Full** -- Checkpoints give automated evidence sufficient for the requirement.
- **Partial** -- Checkpoints cover part of the requirement; manual or procedural evidence is also required.
- **Supporting** -- Checkpoints give supplementary evidence but do not address the requirement directly.
- **N/A** -- No meaningful mapping to code scanning.

---

## Who is in scope and key dates

- **Scope (Art. 2):** products with digital elements made available on the Union market whose intended purpose or reasonably foreseeable use includes a direct or indirect logical or physical data connection to a device or network. Products covered by listed sectoral acts (for example medical devices under Regulations (EU) 2017/745 and 2017/746) are excluded by Art. 2(2). Whether a given piece of free and open-source software falls under the manufacturer obligations depends on whether it is supplied in the course of a commercial activity (not verified at article level; see the Regulation's definitions and recitals).
- **Obligations (Art. 13):** the manufacturer designs, develops and produces to Annex I Part I, handles vulnerabilities to Annex I Part II for the support period, documents a cybersecurity risk assessment, and exercises due diligence when integrating third-party components, including open-source ones (Art. 13(5)). A manufacturer who finds a vulnerability in a component reports it to the component's maintainer and fixes it (Art. 13(6)).
- **Support period (Art. 13(8)):** determined by the expected use time, at least five years unless the product is expected to be in use for less than that. Security updates stay available for at least 10 years or the rest of the support period, whichever is longer (Art. 13(9)).
- **Key dates (Art. 71):**
  - Entered into force on the twentieth day after publication (published 20 November 2024, so 10 December 2024).
  - **11 June 2026:** Chapter IV (Articles 35 to 51, notification of conformity assessment bodies) applies.
  - **11 September 2026:** Article 14 reporting obligations apply.
  - **11 December 2027:** the rest of the Regulation applies.

---

## Annex I Part I -- Cybersecurity Requirements Relating to the Properties of Products

Part I point (1) requires an appropriate level of cybersecurity based on the risks. Point (2) lists what products shall do on the basis of the Art. 13(2) risk assessment, where applicable.

| Annex I Part I | Requirement | Related Checkpoints / Features | Coverage |
|---|---|---|---|
| (1) | Designed, developed and produced to ensure an appropriate level of cybersecurity based on the risks | The whole checkpoint suite; CVSS v4.0 scoring (cvss-scoring.md) to rate risk; owasp-top10.md, cwe-top25.md | **Partial** -- code-level evidence; the risk assessment itself is a manufacturer document |
| (2)(a) | Made available without known exploitable vulnerabilities | Dependency vulnerability scanning (SA-DEP-02), CVE enrichment (cve-database.md, cve-patterns.md), the full static suite, finding-verification.md (separates exploitable from theoretical, which matters for "exploitable") | **Full** for known component CVEs and code-level flaws that are detected; unknown vulnerabilities remain |
| (2)(b) | Secure by default configuration, with reset to original state | SA-DJANGO-03, SA-FLASK-04, SA-LARAVEL-05, SA-WP-08, SA-JOOMLA-04, SA-ANDROID-06 (debug on by default), SA-SPRING-03 (actuator exposure), SA-GRAPHQL-01, SA-GRAPHQL-02, SA-IAC-01, SA-KUBE-01 through SA-KUBE-06, SA-FE-05 and framework CORS checks (permissive defaults), SA-TYPO3-05; hardcoded default credentials via SA-16, SA-04 through SA-06 | **Full** for detectable insecure defaults in code and config; the factory-reset function is **N/A** |
| (2)(c) | Vulnerabilities can be addressed through security updates, with automatic updates on by default (opt-out, notification, postponement) | SA-DEP-01 (update automation), SA-GHA-08 (unverified remote scripts in the pipeline) | **Supporting** -- the update mechanism of a product is a design feature; scanning cannot confirm it exists or is signed (see Part II point (7)) |
| (2)(d) | Protection from unauthorised access: authentication, identity and access management, reporting of possible unauthorised access | authentication-patterns.md, SA-LLM-28, SA-LLM-31, SA-LLM-33, SA-LLM-35, SA-LLM-38, SA-API-01, SA-API-04, framework auth checks (SA-SPRING-01, SA-DJANGO-02, SA-EXPRESS-05), SA-AWS-01 through SA-AWS-04; tenant-isolation.md; SA-AI-LLM-03 (least privilege for agents) | **Partial to Full** -- missing and weak authorization is a core scanner target; "report on unauthorised access" is logging, see (2)(l) |
| (2)(e) | Confidentiality of stored, transmitted and processed data, encryption at rest and in transit with state-of-the-art mechanisms | SA-LLM-23, SA-LLM-39 (post-quantum readiness), SA-LLM-30, weak hash and cipher checks (SA-PY-09, SA-JAVA-10, SA-KT-08, SA-NODE-12, SA-CS-06), TLS validation (SA-GO-06, SA-GO-11, SA-KT-04, SA-DART-02, SA-SWIFT-06), SA-AWS-05, SA-GCP-04, SA-AZURE-03, SA-SWIFT-11; cryptography-guide.md, api-key-encryption.md | **Partial** -- misuse is detected; "state of the art" is a judgement against current guidance |
| (2)(f) | Integrity of data, commands, programs and configuration against unauthorised manipulation; report on corruptions | Deserialization (SA-PY-01, SA-JAVA-01, SA-CS-01, SA-RB-04, SA-LLM-21, SA-SPRING-08), injection checks across the suite, SA-LLM-33 (JWT signature bypass), SA-LLM-35 (constant-time comparison), SA-GHA-03, SA-IAC-04 (integrity of build inputs), memory-safety-and-ipc.md | **Partial** -- integrity of code paths and inputs; signing of programs and configuration is not checked |
| (2)(g) | Data minimisation | SA-NEST-03 (sensitive column returned), SA-API-02 (excessive data exposure), SA-LLM-30 | **Partial** |
| (2)(h) | Availability of essential and basic functions, also after an incident, resilience against denial of service | resource-exhaustion.md, SA-LLM-29, SA-LLM-37 (regex backtracking), SA-API-03, SA-API-05, SA-GRAPHQL-05 (depth limits and batching), SA-AI-LLM-09 | **Partial** |
| (2)(i) | Minimise the negative impact of the product or connected devices on the availability of services of other devices or networks | resource-exhaustion.md (work a request can trigger), SA-LLM-26 (SSRF) | **Supporting** |
| (2)(j) | Limit attack surfaces, including external interfaces | SA-SPRING-03, SA-GRAPHQL-01, SA-API-04, SA-AWS-09, SA-IAC-08, SA-IAC-09, SA-KUBE-05, SA-ANDROID-01 (exported components), protocols-and-rpc.md, memory-safety-and-ipc.md (local interfaces) | **Partial to Full** |
| (2)(k) | Reduce incident impact through exploitation mitigation mechanisms and techniques | Memory-safety and hardening: memory-safety-and-ipc.md, SA-RS-01, SA-RS-02 (Rust unsafe and FFI), SA-IAC-01, SA-KUBE-03, SA-KUBE-04, SA-KUBE-06 (container hardening), SA-AI-02 (sandbox not disabled) | **Partial** -- binary hardening flags (ASLR, stack protection) are not checked |
| (2)(l) | Security-related information by recording and monitoring relevant internal activity, with user opt-out | security-logging.md, SA-48, SA-AWS-11, SA-GCP-10, SA-GO-09, SA-ANDROID-10, SA-FLUTTER-06 (secrets in logs) | **Partial** -- logging code and log hygiene; opt-out is a product decision |
| (2)(m) | Users can securely and easily remove all data and settings permanently | tenant-isolation.md (data lifecycle and deletion) | **Supporting** -- deletion paths can be reviewed by hand; no checkpoint verifies erasure |

---

## Annex I Part II -- Vulnerability Handling Requirements

| Annex I Part II | Requirement | Related Checkpoints / Features | Coverage |
|---|---|---|---|
| (1) | Identify and document vulnerabilities and components, including an SBOM in a commonly used machine-readable format covering at least the top-level dependencies | Dependency and lockfile checks (SA-SC-01, SA-SC-02, SA-DEP-02), automated-scanning.md (SBOM generation with `trivy fs --format cyclonedx`), supply-chain-security.md; findings.json for documented vulnerabilities | **Partial** -- killchain documents how to produce an SBOM and finds vulnerable components; it does not emit an SBOM itself |
| (2) | Remediate vulnerabilities without delay, with security updates; updates separate from feature updates where feasible | Findings with fix guidance in findings.json, SA-DEP-01 | **Supporting** -- remediation speed is a process measure |
| (3) | Effective and regular tests and reviews of product security | A killchain run on a schedule (ci-security-pipeline.md), SA-SAST-02, SA-DEP-02, SA-DEP-03, SARIF export (`dashboard.py --sarif`) into a code scanning platform | **Full** for the automated review part; penetration tests and manual review are separate |
| (4) | Publicly disclose information about fixed vulnerabilities once an update is available (description, affected products, impact, severity, remediation help) | CVSS v4.0 scoring gives the severity field; advisory text is manual | **Supporting** |
| (5) | Policy on coordinated vulnerability disclosure | SA-01, SA-SP-01, SA-SP-02 (SECURITY.md exists and has reporting instructions) | **Partial** -- checks existence of the policy file, not that it is enforced |
| (6) | Facilitate sharing of information about vulnerabilities in the product and in third-party components, including a contact address | SA-01, SA-SP-01, SA-SP-02 (contact in SECURITY.md); `/killchain isitdeadyet` for component health | **Partial** |
| (7) | Mechanisms to securely distribute updates, automatic where applicable | SA-GHA-03, SA-GHA-08, SA-GHA-04 (release pipeline integrity), supply-chain-security.md (provenance) | **Supporting** -- pipeline hygiene; update-channel design and signature verification in the client are not checked |
| (8) | Disseminate security updates without delay, free of charge, with advisory messages | None | **N/A** |

---

## Article 13 -- Manufacturer Obligations That Touch Code

| Article | Obligation | Related Checkpoints / Features | Coverage |
|---|---|---|---|
| 13(5) | Due diligence when integrating third-party components, including free and open-source components | Dependency vulnerability and lockfile checks, `scripts/dependency-sandbox.sh` (install and observe a package before trusting it), `/killchain isitdeadyet` (abandoned, deprecated, relicensed), `/killchain-vet skill` and `/killchain-vet mcp` for agent components, supply-chain-security.md | **Partial to Full** -- the technical half of due diligence |
| 13(6) | Report vulnerabilities found in a component to its maintainer and remediate | findings.json lists the affected component and fix; reporting is manual | **Supporting** |
| 13(7) | Systematically document cybersecurity aspects and known vulnerabilities | findings.json and the HTML dashboard as dated, per-commit records | **Supporting** |
| 13(2)-(4) | Cybersecurity risk assessment, documented and part of the technical documentation | CVSS v4.0 scoring and findings as input | **Supporting** -- the assessment is a manufacturer document |
| 13(8), 13(9) | Support period and availability of updates | None | **N/A** |
| 13(12)-(20) and Annex II | Technical documentation, conformity assessment, user information | None | **N/A** |

---

## Article 14 -- Reporting Obligations (applies from 11 September 2026)

Manufacturers notify the CSIRT designated as coordinator and ENISA simultaneously, through the single reporting platform of Article 16.

| Trigger | Deadlines | Related Checkpoints / Features | Coverage |
|---|---|---|---|
| Actively exploited vulnerability in the product (Art. 14(1), 14(2)) | Early warning without undue delay and within 24 hours of becoming aware; vulnerability notification within 72 hours; final report no later than 14 days after a corrective or mitigating measure is available | findings.json supplies the vulnerability description, severity and impact for the notification and final report; supply-chain-incident-response.md for a compromised component | **Supporting** -- killchain does not detect active exploitation or file reports |
| Severe incident having an impact on the security of the product (Art. 14(3)-(5)) | Early warning within 24 hours; incident notification within 72 hours; final report within one month after the incident notification | security-logging.md (logs that make root cause analysis possible), SA-48 | **Supporting** |

"Severe" is defined in Art. 14(5): the incident negatively affects or can negatively affect the ability of the product to protect the availability, authenticity, integrity or confidentiality of sensitive or important data or functions, or has led or can lead to introduction or execution of malicious code in the product or in the user's systems.

---

## Coverage Summary

| CRA area | Coverage | Strongest evidence |
|---|---|---|
| Part I (2)(a) no known exploitable vulnerabilities | Full | Dependency scanning, CVE data, full static suite |
| Part I (2)(b) secure by default | Full | Debug, exposure, CORS, container and credential-default checks |
| Part I (2)(d), (j) access control, attack surface | Partial to Full | Authorization, exposure and network checks |
| Part I (2)(e), (f), (h), (k), (l) | Partial | Crypto, integrity, DoS, hardening, logging |
| Part I (2)(c), (i), (m) | Supporting | Update, side-effect and erasure design |
| Part II (1), (3), (5), (6) | Partial to Full | SBOM guidance, scheduled scans, SECURITY.md checks |
| Part II (2), (4), (7), (8) | Supporting or N/A | Process and distribution |
| Art. 14 reporting | Supporting | Content for the reports only |

## Gaps

1. No SBOM output of its own (automated-scanning.md documents a CycloneDX command; the CRA says "commonly used and machine-readable format" and the Commission may specify format and elements by implementing act under Art. 13(24)).
2. No check of binary hardening (ASLR, stack protection, RELRO) or of update signature verification.
3. No detection of actively exploited vulnerabilities in the product and no reporting workflow or 24-hour clock.
4. No coordinated vulnerability disclosure process check beyond the existence of a SECURITY.md.
5. No conformity assessment, technical documentation (Annex VII) or user information (Annex II) support; the product category (default, important or critical) and the applicable assessment module are outside scanner scope (not verified here).

## How to Use This in an Audit

1. Establish whether the item is a product with digital elements, who the manufacturer is, and whether open-source supply is commercial. Do not decide this from the code.
2. Run a full scan with `findings.json` and use the dashboard as dated, per-commit evidence for Part I (2)(a) and Part II (3). Export SARIF (`dashboard.py --sarif`) for the manufacturer's code scanning platform.
3. Walk Part I (2)(a) to (m) in order; for each row either cite the checkpoint evidence or record an open item. Treat Supporting and N/A rows as the manufacturer's to evidence.
4. For Part II (1) and Art. 13(5), generate the SBOM with the command in automated-scanning.md, run `/killchain isitdeadyet`, and vet third-party skills and MCP servers with `/killchain-vet skill` and `/killchain-vet mcp`.
5. Mention the dates: reporting under Art. 14 already applies from 11 September 2026; the rest from 11 December 2027.

---

## Changelog

| Date | Version | Changes |
|---|---|---|
| 2026-12-09 | 1.0.0 | Initial CRA mapping: Annex I Parts I and II, Art. 13, Art. 14, application dates |
