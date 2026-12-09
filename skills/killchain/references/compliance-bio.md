# BIO / BIO2 (Baseline Informatiebeveiliging Overheid) -- Checkpoint Mapping

Maps the Dutch government information security baseline, Baseline Informatiebeveiliging Overheid (BIO, now BIO2), to killchain checkpoints. BIO builds on ISO/IEC 27001 and 27002, so this mapping goes through the ISO 27002:2022 control numbers. Written in English; Dutch terms are kept where useful. Checkpoints prefixed with LIVE-* are runtime checks; all others are defined in checkpoints.yaml.

**Current version:** BIO2 version 1.3, published in the Staatscourant on 5 March 2026 (per nldigitalgovernment.nl; the Staatscourant text itself is dated 2 March 2026 in one search result, not resolved). It replaces version 1.2, which the Overheidsbrede Beleidsoverleg Digitale Overheid (OBDO) adopted on 23 September 2025, and replaces BIO 1.04 (the 1.04zv line). Next version targeted for end 2027, with an evaluation across government tiers in 2026.
**Applies to:** central government (Rijk), provinces (provincies), water authorities (waterschappen) and municipalities (gemeenten). The Cyberbeveiligingswet (Cbw) ministerial regulation points to BIO2 for the mandatory government measures ("verplichte maatregelen"); three measures are exempt from Cbw requirements but stay subject to mandatory self-regulation (zelfregulering). Whether and how BIO2 binds municipalities was described inconsistently in sources: confirm with the official text (not verified).
**Basis on ISO:** BIO2 is aligned to ISO/IEC 27001:2022 and 27002:2022 (not verified from the official page; the mapping below assumes the 27002:2022 numbering).
**Basis of this mapping:** public control titles and ISO 27002:2022 numbers only. ISO standards are paywalled and not quoted. BIO2 control numbers and its government-specific additional measures are not reproduced because they were not verified.

**Sources checked:** https://www.nldigitalgovernment.nl/netherlands-digitalisation-strategy-nds/dossierpostcontext/bio2-version-1-3-for-all-government-tiers/ (fetched), https://zoek.officielebekendmakingen.nl/stcrt-2026-7416.pdf (seen in search results, not opened), https://privacy-web.nl/en/nieuws/nieuwe-bio2-vastgesteld-overheid-scherpt-informatiebeveiliging-aan (search result), https://www.digitaleoverheid.nl and https://bio-overheid.nl (not opened).

**Legend:**
- **Full** -- Checkpoints provide automated evidence sufficient for the control.
- **Partial** -- Checkpoints cover part of the control; manual/procedural evidence also required.
- **Supporting** -- Checkpoints provide supplementary evidence but do not directly implement the control.
- **N/A** -- Control has no meaningful mapping to code or runtime scanning.

---

## Mapping through ISO 27002:2022

Controls not listed are organisational, people or physical and are **N/A** for a code scanner (policies and roles, HR security, physical security, BCM, asset inventory, supplier contracts, awareness).

| ISO 27002:2022 control (BIO2 builds on it) | Related checkpoints and features | Coverage |
|---|---|---|
| 5.7 Threat intelligence | cve-database.md, cve-patterns.md, modern-attacks.md, `/killchain isitdeadyet` | **Supporting** |
| 5.15, 5.18 Access control, access rights | SA-AWS-01, SA-AWS-02, SA-AWS-04, SA-AZURE-02, SA-API-01, SA-API-04, SA-LLM-31, SA-LLM-38, SA-GRAPHQL-04 | **Partial** |
| 5.17 Authentication information | SA-04 to SA-06, SA-DJANGO-05, SA-FLASK-05, SA-LLM-35, SA-PY-09, SA-23, SA-24, authentication-patterns.md | **Partial** |
| 5.19-5.22 Supplier and ICT supply chain security | SA-DEP-01 to SA-DEP-03, SA-SC-01, SA-GHA-03, SA-IAC-04, SA-KUBE-07, SA-AI-04, supply-chain-security.md, `/killchain-vet skill` and `/killchain-vet mcp` | **Partial** |
| 5.23 Cloud services | SA-AWS-*, SA-GCP-*, SA-AZURE-*, iac-security.md, aws-security.md, gcp-security.md, azure-security.md | **Partial** |
| 5.28 Collection of evidence | findings.json with findings.schema.json, SARIF export (`dashboard.py --sarif`), timestamped scan output | **Supporting** |
| 5.34 Privacy and PII protection | security-logging.md, SA-48, SA-LLM-30, SA-API-02; see compliance-gdpr.md | **Supporting** |
| 8.2 Privileged access rights | SA-AWS-01, SA-AWS-02, SA-AWS-04, SA-KUBE-01, SA-KUBE-03, SA-KUBE-06, SA-IAC-07 | **Partial** |
| 8.3 Information access restriction | SA-40, SA-LLM-28, SA-API-01, SA-API-04, SA-LLM-31, SA-AI-LLM-07, tenant-isolation.md | **Partial** |
| 8.4 Access to source code | SA-02 to SA-06, SA-SEC-01 to SA-SEC-04, SA-DEP-03 (gitleaks), SA-AI-01, SA-GHA-05, SA-GHA-01 | **Partial** |
| 8.5 Secure authentication | SA-FASTAPI-06, SA-LLM-33 (JWT), SA-LLM-35, SA-LLM-25 (CSRF), SA-AWS-02 (conditions such as MFA), SA-49 (session fixation) | **Partial** |
| 8.7 Protection against malware | the killchain-vet skill (agent skills and MCP servers), supply-chain-security.md, SA-GHA-08 (remote script piped to shell) | **Partial** |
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

## Government-specific points

| Topic | Note | Coverage |
|---|---|---|
| Cyberbeveiligingswet (Cbw) alignment | BIO2 is the reference for mandatory measures in the government sector. Killchain gives technical evidence only; Cbw duties (risk management, incident reporting) are organisational | **N/A** |
| Cloud and externally hosted services | Cloud checkpoints evidence configuration; sovereignty and contract terms are not checked | **Partial** |
| Verantwoording (accountability) and the in-control statement | findings.json, CVSS v4.0 scores and SARIF export can back the technical part of the verantwoording | **Supporting** |
| Evidence for BIO audits | Scan output is reproducible and timestamped; an auditor still needs the Statement of Applicability (Verklaring van Toepasselijkheid) and procedures | **Supporting** |

## Gaps

- Everything organisational: beleid, rollen, risicoanalyse, continuiteit, awareness, fysieke beveiliging.
- Information deletion (27002 8.10) and test data (8.33) have no checkpoints.
- No SBOM or asset inventory (5.9).
- No check that a specific control is actually in the organisation's Statement of Applicability.

## Using this in an audit

1. Scope the system and its hosting (cloud, Rijk, shared services).
2. Run `/killchain`; add `/killchain-vet skill` or `/killchain-vet mcp` for AI tooling in use.
3. Record findings in `findings.json`, score with CVSS v4.0, export SARIF where the platform takes it.
4. Cite the rows above as technical evidence next to the organisation's own BIO2 control documentation. Treat Partial as incomplete.

## Cross-References

| Related document | File |
|---|---|
| ISO 27001:2022 Annex A | compliance-iso27001.md |
| NEN 7510 (healthcare, same ISO base) | compliance-nen7510.md |
| GDPR (AVG) | compliance-gdpr.md |
| Security logging | security-logging.md |

## Changelog

| Date | Version | Changes |
|---|---|---|
| 2026-12-09 | 1.0.0 | Initial BIO2 v1.3 mapping through ISO 27002:2022 numbering |
