# ISO/IEC 27701 Privacy Information Management -- Checkpoint Mapping

Maps ISO/IEC 27701 (privacy information management system, PIMS) to killchain checkpoints, for the PII controls a code and configuration scanner can evidence: logging of PII, encryption, retention and deletion, data minimisation. Checkpoints prefixed with LIVE-* are runtime checks; all others are defined in checkpoints.yaml.

**Current edition:** ISO/IEC 27701:2025, second edition, published October 2025 (announced 14 October 2025). It replaces the 2019 edition.
**What changed (per secondary sources):** it is now a standalone standard that no longer requires ISO/IEC 27001 or 27002 to be implemented; expanded guidance for controllers and processors; more attention to personal data in AI and digital ecosystems. The transition period for certification is not confirmed (one certification body suggested it could be as short as two years); check with the certification body.
**Basis of this mapping:** public control topics and ISO/IEC 27002:2022 control numbers only. The standard is paywalled and is not quoted. The control numbering of the 2025 edition is not verified; where a 2019 number is given it is marked (2019).

**Sources checked:** https://www.iso.org/standard/85819.html (returned HTTP 403 when fetched; listing seen only through search results), https://www.dnv.com/news/2025/iso-iec-27701-standard-update-release/, https://www.kiwa.com/en/nl/areas-of-expertise/cyber-security/news/isoiec-277012025-published-updated-privacy-standard-offers-organizations-more-guidance/ (not opened, seen in search results).

**Legend:**
- **Full** -- Checkpoints provide automated evidence sufficient for the control.
- **Partial** -- Checkpoints cover part of the control; manual/procedural evidence also required.
- **Supporting** -- Checkpoints provide supplementary evidence but do not directly implement the control.
- **N/A** -- Control has no meaningful mapping to code or runtime scanning.

Most PIMS controls (lawful basis, consent records, data subject request handling, privacy notices, DPIA, roles) are organisational and N/A. The tables below cover the technical ones.

---

## Controller and processor technical controls

| PII control topic | Related checkpoints and features | Coverage |
|---|---|---|
| **Logging of PII** (27002 8.15, 8.11, 5.34) | SA-48 (log injection), SA-ANDROID-10 and SA-IOS-10 (sensitive data in log output), SA-LLM-30 (sensitive data in errors and responses), SA-API-06, SA-GRAPHQL-02 (verbose errors), SA-AI-LLM-02 (agent configs leaking sensitive data), security-logging.md ("What NOT to Log") | **Partial** -- detects known leak patterns; no PII classifier over log statements |
| **Audit logging of PII access** (27002 8.15) | SA-AWS-11 (CloudTrail), SA-GCP-10 (audit log exemptions), SA-AZURE-09 (diagnostic settings), security-logging.md ("Data Access to Sensitive Resources") | **Partial** -- cloud audit config; application-level access logs need LLM review |
| **Encryption at rest** (27002 8.24) | SA-AWS-05, SA-AWS-06 (S3 public), SA-AWS-10 (KMS rotation), SA-GCP-04, SA-GCP-09, SA-AZURE-03, SA-AZURE-07, SA-ANDROID-04, SA-ANDROID-09, SA-IOS-05, SA-FE-04 (secrets in client storage), api-key-encryption.md | **Partial** -- exposure and key handling; no check that a given PII column is encrypted |
| **Encryption in transit** (27002 8.24, 5.14) | LIVE-TLS-* runtime checks, SA-GO-06, SA-GO-11, SA-ANDROID-05, SA-IOS-02, SA-LLM-24 (security headers), SA-LLM-39 (post-quantum readiness), security-headers.md | **Good** |
| **Cryptographic practice** (27002 8.24) | SA-LLM-23, SA-PY-09, SA-PY-10, SA-IOS-08, SA-23, SA-24, cryptography-guide.md | **Partial** |
| **Access to PII** (27002 5.15, 5.18, 8.3) | SA-40, SA-LLM-28 (IDOR), SA-API-01 (BOLA), SA-API-02 (excessive data exposure), SA-API-04, SA-GRAPHQL-04, SA-LLM-31, SA-AWS-01, SA-AZURE-02 | **Partial** |
| **Data minimisation** (2019: 7.4.4) | SA-API-02 (excessive data exposure, mass assignment), SA-GRAPHQL-04 (sensitive field without authorization), SA-AI-LLM-02 (secrets and personal data loaded into agent context) | **Supporting** -- over-exposure in responses only; collection minimisation is a design review |
| **Retention and deletion** (27002 8.10; 2019: 7.4.7) | None. Cloud lifecycle and TTL settings are not checked | **N/A** (gap) |
| **Sub-processors and suppliers** (27002 5.19-5.22) | SA-DEP-01 to SA-DEP-03, SA-SC-01, SA-AI-04, SA-GHA-03, supply-chain-security.md, the killchain-vet skill (third-party skills and MCP servers that receive personal data) | **Partial** |
| **Transfers and disclosure to third parties** | SA-LLM-26 (SSRF), SA-AI-LLM-05, SA-FE-05 (CORS wildcard); no data-flow mapping to third countries | **Supporting** |
| **Pseudonymisation / de-identification** | None | **N/A** (gap) |
| **Secrets and credentials protecting PII stores** (27002 8.4, 5.17) | SA-02 to SA-06, SA-SEC-01 to SA-SEC-04, SA-DEP-03 (gitleaks), SA-IAC-02, SA-IAC-03, SA-AWS-12, SA-KUBE-08 | **Full** for source and config exposure |
| **Vulnerability management of PII systems** (27002 8.8) | SA-DEP-01 to SA-DEP-03, SA-SAST-01, SA-SAST-02, cve-database.md, CVSS v4.0 (cvss-scoring.md), findings.json | **Full** |
| **Privacy of AI systems** | SA-AI-LLM-06 (training and RAG data), SA-AI-LLM-07 (vector store tenant isolation), tenant-isolation.md, llm-security.md | **Partial** |

## Organisational controls

Privacy policy, roles, records of processing, lawful basis and consent, privacy notices, data subject rights handling, DPIA, breach notification procedure, processor contracts: **N/A**. SA-SP-01 and SA-SP-02 (SECURITY.md with reporting process) support only the vulnerability reporting part.

---

## Gaps

- No data retention or deletion checks (also the main gap in compliance-iso27001.md, 27002 8.10).
- No PII discovery or classification, so "is this log line personal data" stays a manual call.
- No pseudonymisation or tokenisation checks.
- No data flow or third-country transfer mapping.
- No test-data checks for production PII in fixtures (27002 8.33).

## Using this in an audit

1. Identify PII stores, log sinks and processors from the architecture.
2. Run `/killchain` with the secrets scanner and dependency scanning; review logging and storage areas by hand for the gaps above.
3. Record findings in `findings.json`, score with CVSS v4.0, export SARIF if needed.
4. Pair with the GDPR mapping for Article 32 and 25 evidence, and ISO 27001 for the security controls the PIMS relies on.

## Cross-References

| Related document | File |
|---|---|
| GDPR (Articles 25, 32, 35) | compliance-gdpr.md |
| ISO 27001:2022 Annex A | compliance-iso27001.md |
| Security logging | security-logging.md |
| Cryptography | cryptography-guide.md |
| HIPAA (health data, US) | compliance-hipaa.md |

## Changelog

| Date | Version | Changes |
|---|---|---|
| 2026-12-09 | 1.0.0 | Initial ISO/IEC 27701:2025 mapping, by topic with 27002:2022 numbers |
