# NEN 7510 (Dutch Healthcare Information Security) -- Checkpoint Mapping

Maps NEN 7510, the Dutch information security standard for healthcare (informatiebeveiliging in de zorg), and the related NEN 7512 and NEN 7513 to killchain checkpoints. NEN 7510 builds on ISO/IEC 27001 and 27002, so the mapping goes through the ISO 27002:2022 control numbers. NEN 7513 (logging of actions on personal health information) maps directly to logging checkpoints. Checkpoints prefixed with LIVE-* are runtime checks; all others are defined in checkpoints.yaml.

**Current edition:** NEN 7510-1:2024 (management system requirements, carries the ISO/IEC 27001:2022 clauses 4-10) and NEN 7510-2:2024 (controls, based on ISO/IEC 27002:2022 with healthcare guidance), published December 2024 (16 December 2024 per Kiwa; NEN Connect shows 2024-12-01 for part 2, not resolved). They replace NEN 7510:2017+A1:2020. Certified organisations must have transitioned by 20 February 2027 (per Kiwa).
**Related:** NEN 7512 (trust basis for data exchange between care parties; current edition not verified). NEN 7513:2024 (logging; nen.nl reference nen-7513-2024-nl-329182, December 2024 per a Logius document). NPR 7523 (practical guideline for NEN 7513, published 8 July 2025 per search result).
**Basis of this mapping:** public control titles and ISO 27002:2022 numbers only. NEN and ISO standards are paywalled and not quoted. Healthcare-specific additions in NEN 7510-2 and the clause-level content of NEN 7512 and 7513 are not reproduced because they were not verified.

**Sources checked:** https://connect.nen.nl/Standard/Detail/3716055 (NEN 7510-2:2024, search result), https://www.kiwa.com/en/nl/areas-of-expertise/cyber-security/news/nen-7510-for-healthcare-sector-information-security-updated/ (search result), https://www.nen.nl/nen-7513-2024-nl-329182 (cited by Logius, not opened), https://logius-standaarden.github.io/logboek-extensie-nen7513 (search result), https://wpn.nen.nl/app/uploads/sites/16/2024/05/NEN-7510.pdf (search result). nen.nl itself was not opened.

**Legend:**
- **Full** -- Checkpoints provide automated evidence sufficient for the control.
- **Partial** -- Checkpoints cover part of the control; manual/procedural evidence also required.
- **Supporting** -- Checkpoints provide supplementary evidence but do not directly implement the control.
- **N/A** -- Control has no meaningful mapping to code or runtime scanning.

---

## NEN 7510-2:2024 through ISO 27002:2022

Controls not listed are organisational, people or physical and are **N/A** for a code scanner.

| ISO 27002:2022 control (NEN 7510-2 builds on it) | Related checkpoints and features | Coverage |
|---|---|---|
| 5.7 Threat intelligence | cve-database.md, cve-patterns.md, modern-attacks.md, `/killchain isitdeadyet` | **Supporting** |
| 5.15, 5.18 Access control, access rights | SA-AWS-01, SA-AWS-02, SA-AWS-04, SA-AZURE-02, SA-API-01, SA-API-04, SA-LLM-31, SA-LLM-38, SA-GRAPHQL-04 | **Partial** |
| 5.17 Authentication information | SA-04 to SA-06, SA-DJANGO-05, SA-FLASK-05, SA-LLM-35, SA-PY-09, SA-23, SA-24, authentication-patterns.md | **Partial** |
| 5.19-5.22 Supplier and ICT supply chain security | SA-DEP-01 to SA-DEP-03, SA-SC-01, SA-GHA-03, SA-IAC-04, SA-KUBE-07, SA-AI-04, supply-chain-security.md, `/killchain skill` and `/killchain mcp` (agent-skill-scan.md) | **Partial** |
| 5.23 Cloud services | SA-AWS-*, SA-GCP-*, SA-AZURE-*, iac-security.md, aws-security.md, gcp-security.md, azure-security.md | **Partial** |
| 5.28 Collection of evidence | findings.json with findings.schema.json, SARIF export (`dashboard.py --sarif`), timestamped scan output | **Supporting** |
| 5.34 Privacy and PII protection | security-logging.md, SA-48, SA-LLM-30, SA-API-02; see compliance-gdpr.md | **Supporting** |
| 8.2 Privileged access rights | SA-AWS-01, SA-AWS-02, SA-AWS-04, SA-KUBE-01, SA-KUBE-03, SA-KUBE-06, SA-IAC-07 | **Partial** |
| 8.3 Information access restriction | SA-40, SA-LLM-28, SA-API-01, SA-API-04, SA-LLM-31, SA-AI-LLM-07, tenant-isolation.md | **Partial** |
| 8.4 Access to source code | SA-02 to SA-06, SA-SEC-01 to SA-SEC-04, SA-DEP-03 (gitleaks), SA-AI-01, SA-GHA-05, SA-GHA-01 | **Partial** |
| 8.5 Secure authentication | SA-FASTAPI-06, SA-LLM-33 (JWT), SA-LLM-35, SA-LLM-25 (CSRF), SA-AWS-02 (conditions such as MFA), SA-49 (session fixation) | **Partial** |
| 8.7 Protection against malware | skill-scan.sh (agent skills and MCP servers), supply-chain-security.md, SA-GHA-08 (remote script piped to shell) | **Partial** |
| 8.8 Management of technical vulnerabilities | All checkpoints, SA-DEP-01 to SA-DEP-03, SA-SAST-01, SA-SAST-02, CVSS v4.0 (cvss-scoring.md), cve-database.md | **Full** |
| 8.9 Configuration management | SA-DJANGO-03, SA-IAC-*, SA-KUBE-*, iac-security.md, kubernetes-security.md | **Full** |
| 8.10 Information deletion | None | **N/A** (gap) |
| 8.11 Data masking | SA-ANDROID-10, SA-IOS-10, SA-LLM-30, security-logging.md | **Supporting** |
| 8.12 Data leakage prevention | SA-SEC-01 to SA-SEC-04, SA-FE-04, SA-ANDROID-04, SA-IOS-05, SA-AWS-05, SA-AWS-06, SA-GCP-04, SA-AZURE-03 | **Partial** |
| 8.15 Logging | SA-AWS-11, SA-GCP-10, SA-AZURE-09, SA-48, SA-GO-09, security-logging.md | **Partial** |
| 8.16 Monitoring activities | LIVE-* runtime checks, SA-AWS-11 | **Supporting** |
| 8.20-8.22 Network security, services, segregation | SA-IAC-09, SA-AZURE-10, SA-KUBE-05, SA-IAC-08, SA-GCP-07 | **Partial** |
| 8.21 Security of network services (TLS) | LIVE-TLS-*, SA-GO-06, SA-GO-11, SA-ANDROID-05, SA-IOS-02, SA-LLM-24, security-headers.md | **Good** |
| 8.24 Use of cryptography | SA-LLM-23, SA-LLM-39 (post-quantum readiness), SA-AWS-10, SA-PY-09, SA-IOS-08, SA-ANDROID-09, cryptography-guide.md | **Partial** |
| 8.25-8.28 Secure development, requirements, architecture, coding | All language and framework checkpoints, owasp-top10.md, cwe-top25.md, input-validation.md, ci-security-pipeline.md, SA-SAST-01, SA-SAST-02, SA-LLM-21, SA-LLM-26, SA-LLM-27 | **Full** |
| 8.29 Security testing in development | All checkpoints, LIVE-* runtime checks, CVSS v4.0, hunter and verifier workflow (finding-verification.md) | **Full** |
| 8.30 Outsourced development | Dependency scanning, supply-chain-security.md | **Supporting** |
| 8.31 Separation of environments | SA-DJANGO-03 (DEBUG), SA-ANDROID-06 (debuggable), SA-GRAPHQL-02 | **Partial** |
| 8.32 Change management | SA-GHA-01 to SA-GHA-08, SA-DEP-01 | **Supporting** |

---

## NEN 7513 -- Logging of actions on personal health information

NEN 7513 concerns recording who did what to which patient record and when (event attributes per the standard: not verified). Killchain can show that logging exists in cloud config and that logs do not leak or get forged; it cannot confirm that every read, write and disclosure of a patient record is logged in the application. That needs an LLM review of the data access layer against security-logging.md ("Data Access to Sensitive Resources" and "Audit Trail Requirements").

| Topic | Related checkpoints and features | Coverage |
|---|---|---|
| Audit log of access to patient data (cloud and platform) | SA-AWS-11 (CloudTrail multi-region and log validation), SA-GCP-10 (audit log exemptions), SA-AZURE-09 (diagnostic settings) | **Partial** |
| Application-level access log per record | security-logging.md review; no mechanical checkpoint | **Partial** (LLM review only) |
| Log integrity (no forgery) | SA-48 (log injection, CWE-117), SA-AWS-11 (log validation) | **Partial** |
| No patient data in general logs | SA-ANDROID-10, SA-IOS-10, SA-LLM-30, SA-API-06, SA-GRAPHQL-02, security-logging.md | **Partial** |
| Access restriction on the log store | SA-AWS-05, SA-AWS-06, SA-GCP-04, SA-AZURE-03, SA-AWS-01 | **Partial** |
| Logboek Dataverwerkingen (Logius) | Dutch government logging standard with a NEN 7513 extension; not checked by killchain | **N/A** |

## NEN 7512 -- Secure exchange of health data between parties

| Topic | Related checkpoints and features | Coverage |
|---|---|---|
| Transport security between parties | LIVE-TLS-*, SA-GO-06, SA-GO-11, SA-ANDROID-05, SA-IOS-02, SA-LLM-39 (post-quantum readiness), security-headers.md | **Good** |
| Authentication of parties and services | SA-LLM-33, SA-FASTAPI-06, SA-AZURE-04 (anonymous function), SA-GCP-07 (public function), SA-API-04, protocols-and-rpc.md | **Partial** |
| Trust framework, certificates (PKIoverheid, UZI) and agreements between parties | Not checked | **N/A** |

## Healthcare-specific gaps

- No check for BSN (citizen service number) or other patient identifiers in logs, URLs or analytics. Treat as a manual or custom-pattern review.
- No retention and deletion checks (27002 8.10; medical record retention is a legal matter).
- No medical-device or software-as-medical-device checks (MDR) beyond general code security.
- No check that access to a patient record is limited to a treatment relationship (behandelrelatie); this is business logic for LLM review of the authorization code (SA-LLM-28, SA-API-01).
- Everything organisational (Verklaring van Toepasselijkheid, risk analysis, roles, continuity).

## Using this in an audit

1. Scope the systems that hold or exchange patient data and their log sinks.
2. Run `/killchain`; add a focused review of the data access layer for NEN 7513 logging.
3. Record findings in `findings.json`, score with CVSS v4.0, export SARIF if needed.
4. Attach the rows above as technical evidence for the Statement of Applicability (Verklaring van Toepasselijkheid). NEN 7510-2 guidance must be addressed there, so Partial rows need a written justification.

## Cross-References

| Related document | File |
|---|---|
| ISO 27001:2022 Annex A | compliance-iso27001.md |
| BIO2 (Dutch government, same ISO base) | compliance-bio.md |
| GDPR (AVG, health data is special category) | compliance-gdpr.md |
| HIPAA (US equivalent) | compliance-hipaa.md |
| Security logging | security-logging.md |

## Changelog

| Date | Version | Changes |
|---|---|---|
| 2026-12-09 | 1.0.0 | Initial NEN 7510-1/-2:2024 mapping with NEN 7512 and NEN 7513 sections |
