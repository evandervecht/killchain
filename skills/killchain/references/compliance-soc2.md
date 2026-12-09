# SOC 2 Trust Services Criteria — Security Audit Checkpoint Mapping

Mapping of AICPA SOC 2 Type II Trust Services Criteria (2017, with 2022 revisions) to the 592 killchain checkpoints. This reference enables auditors and engineering teams to demonstrate how automated code and runtime scanning satisfies SOC 2 control requirements.

**Scope:** Common Criteria (CC) series — Security category. Availability, Processing Integrity, Confidentiality, and Privacy criteria are noted where checkpoint overlap exists but are not the primary focus.

**Legend:**
- **Full** — Checkpoints provide automated evidence sufficient for the control.
- **Partial** — Checkpoints cover part of the control; manual/procedural evidence also required.
- **Procedural** — Control is primarily organizational/procedural; checkpoints provide supporting evidence only.
- **N/A** — Control has no meaningful mapping to code or runtime scanning.

---

## CC1 — Control Environment

| SOC 2 Control | Control Description | Related Checkpoints | Coverage |
|---|---|---|---|
| CC1.1 | Entity demonstrates commitment to integrity and ethical values | N/A — organizational policy | **N/A** |
| CC1.2 | Board exercises oversight responsibility | N/A — governance | **N/A** |
| CC1.3 | Management establishes structure, authority, and responsibility | N/A — organizational | **N/A** |
| CC1.4 | Entity demonstrates commitment to competence | N/A — HR/training | **N/A** |
| CC1.5 | Entity holds individuals accountable | Security logging checkpoints provide audit trail: SA-AWS-11 (CloudTrail), SA-GCP-10 (audit log exemptions), SA-AZURE-09 (diagnostic settings) | **Partial** |

---

## CC2 — Communication and Information

| SOC 2 Control | Control Description | Related Checkpoints | Coverage |
|---|---|---|---|
| CC2.1 | Entity obtains or generates relevant, quality information | CVE database (cve-database.md) integration, dependency scanning checkpoints across all languages | **Partial** |
| CC2.2 | Entity internally communicates information | Security logging: SA-48 (log injection), SA-GO-09 (unstructured logging), SA-EX-04, SA-ANDROID-10, SA-IOS-10 (sensitive data in logs), security-logging.md | **Partial** |
| CC2.3 | Entity communicates with external parties | LIVE-HDR-* (security headers communicate security posture to browsers), LIVE-TLS-* | **Partial** |

---

## CC3 — Risk Assessment

| SOC 2 Control | Control Description | Related Checkpoints | Coverage |
|---|---|---|---|
| CC3.1 | Entity specifies objectives with sufficient clarity | N/A — organizational risk framework | **N/A** |
| CC3.2 | Entity identifies and analyzes risks | All vulnerability detection checkpoints (592 total), CVSS scoring (cvss-scoring.md), CWE Top 25 mapping (cwe-top25.md) | **Full** |
| CC3.3 | Entity considers potential for fraud | Injection checkpoints (SA-17, SA-PY-07, SA-JAVA-05, SA-NODE-01), authentication checkpoints (SA-20, SA-LLM-33, SA-SPRING-01, SA-FASTAPI-06), CSRF checkpoints (SA-DJANGO-02, SA-SPRING-04, SA-RAILS-04, SA-LLM-25) | **Partial** |
| CC3.4 | Entity identifies and assesses changes | CI/CD pipeline checkpoints, dependency scanning, supply-chain-security.md | **Partial** |

---

## CC4 — Monitoring Activities

| SOC 2 Control | Control Description | Related Checkpoints | Coverage |
|---|---|---|---|
| CC4.1 | Entity selects, develops, and performs ongoing evaluations | All automated scanning checkpoints serve as ongoing evaluations when integrated into CI/CD | **Full** |
| CC4.2 | Entity evaluates and communicates deficiencies | CVSS scoring output, severity classifications (Critical/High/Medium/Low/Info) | **Partial** |

---

## CC5 — Control Activities

| SOC 2 Control | Control Description | Related Checkpoints | Coverage |
|---|---|---|---|
| CC5.1 | Entity selects and develops control activities | All 592 checkpoints represent control activities for software security | **Full** |
| CC5.2 | Entity selects and develops technology controls | Language-specific checkpoints (SA-JS-*, SA-PY-*, SA-JAVA-*, SA-CS-*, SA-GO-*, SA-RS-*, SA-RB-*), framework checkpoints, cloud checkpoints | **Full** |
| CC5.3 | Entity deploys control activities through policies | CI security pipeline checkpoints (ci-security-pipeline.md) | **Partial** |

---

## CC6 — Logical and Physical Access Controls

| SOC 2 Control | Control Description | Related Checkpoints | Coverage |
|---|---|---|---|
| CC6.1 | Logical and physical access controls — implementation | **Authentication:** SA-SPRING-01 (permitAll scope), SA-DOTNET-01 (auth middleware ordering), SA-FASTAPI-01, SA-FASTAPI-06 (OAuth2/JWT), SA-NEST-01 (Guards), SA-GIN-01, SA-NEXT-02, SA-NUXT-01, SA-20 (LLM review of authentication) **Authorization:** SA-SPRING-05 (method security), SA-DOTNET-03 ([AllowAnonymous]), SA-BLAZOR-04 ([Authorize] with prerender), SA-RAILS-01 (mass assignment), SA-40 (IDOR), SA-LLM-28 **IAM:** SA-AWS-01 (IAM wildcard policies), SA-AWS-02 (AssumeRole conditions), SA-GCP-01 (IAM bindings), SA-GCP-02 (service account keys), SA-AZURE-01 (RBAC assignments), SA-AZURE-02 (Storage Blob Data Owner scope) | **Full** |
| CC6.2 | Prior to issuing credentials, entity registers and authorizes new users | SA-SPRING-01, SA-DOTNET-01 (authentication configuration only; no registration workflow check) | **Procedural** |
| CC6.3 | Entity authorizes, modifies, or removes access | SA-AWS-01 (IAM policy review), SA-GCP-01 (IAM binding review), SA-AZURE-01 (RBAC review), SA-RAILS-01 (mass assignment prevention) | **Partial** |
| CC6.4 | Entity restricts physical access | N/A — physical security | **N/A** |
| CC6.5 | Entity discontinues logical and physical protections over assets | N/A — primarily decommissioning | **N/A** |
| CC6.6 | System boundaries — restricting external access | **Security Headers:** LIVE-HDR-CSP, LIVE-HDR-XCONTENTTYPEOPTIONS, LIVE-HDR-XFRAMEOPTIONS, LIVE-HDR-HSTS, LIVE-HDR-REFERRERPOLICY, LIVE-HDR-PERMISSIONSPOLICY (missing security header checks) **TLS:** LIVE-TLS-VERSION (TLS version), LIVE-TLS-NOSSL (no HTTPS) **CORS:** LIVE-CORS-WILDCARD (wildcard origin), LIVE-CORS-CREDS (credentials mode) **Network/Firewall:** SA-AWS-09 (security groups), SA-AZURE-06 (NSG rules), SA-GCP-08 (VPC firewall rules), SA-IAC-09, SA-KUBE-05 | **Full** |
| CC6.7 | Restriction of privileged access | SA-AWS-01 (IAM wildcard `*` detection), SA-AWS-04 (iam:PassRole), SA-AWS-08 (AdministratorAccess), SA-GCP-01 (primitive roles), SA-GCP-02 (service account keys), SA-AZURE-01 (Owner role assignments) | **Full** |
| CC6.8 | Entity prevents or detects unauthorized or malicious software | Dependency scanning across all languages, supply-chain-security.md checkpoints, CVE database lookups, SA-DEP-01, SA-DEP-02, SA-SC-01 (dependency vulnerability) checkpoints | **Full** |

---

## CC7 — System Operations

| SOC 2 Control | Control Description | Related Checkpoints | Coverage |
|---|---|---|---|
| CC7.1 | Detection of vulnerabilities | **All code scanning checkpoints (592)** organized by category: **Injection:** SA-17 (SQLi review), SA-PY-07, SA-JAVA-05, SA-CS-03, SA-GO-03, SA-RS-06, SA-RB-07, SA-DJANGO-01, SA-DOTNET-02, SA-WP-01 **XSS:** SA-13 (legacy), SA-19, SA-JS-02, SA-REACT-01, SA-VUE-01, SA-ANG-01, SA-FE-01 **CSRF:** SA-DJANGO-02, SA-SPRING-04, SA-RAILS-04, SA-DOTNET-06, SA-LLM-25 **Command Injection:** SA-PY-04, SA-JAVA-07, SA-GO-04, SA-NODE-01, SA-CS-05 **Deserialization:** SA-21, SA-PY-01, SA-JAVA-01, SA-CS-01, SA-RB-04 **Path Traversal:** SA-53, SA-NODE-02, SA-JAVA-12, SA-GO-05, SA-RS-08 **XXE:** SA-18, SA-JAVA-06, SA-CS-04, SA-PY-13 **SSRF:** SA-LLM-26, SA-JAVA-11, SA-GO-08, SA-NODE-15 **CVE Mapping:** cve-database.md (known CVE patterns) **Dependency Scanning:** SA-DEP-01, SA-DEP-02, SA-SC-01 | **Full** |
| CC7.2 | Monitoring of system components for anomalies | **Cloud Audit Logging:** SA-AWS-11 (CloudTrail multi-region and log validation), SA-GCP-10 (audit log exemptions), SA-AZURE-09 (diagnostic settings) **Application Logging:** SA-48, SA-GO-09, SA-EX-04, SA-ANDROID-10, SA-IOS-10 **Runtime Monitoring:** LIVE-* checkpoints (all runtime checks) | **Partial** |
| CC7.3 | Entity evaluates detected events to determine incidents | CVSS v4.0 scoring (cvss-scoring.md), severity classification, CWE mapping | **Partial** |
| CC7.4 | Entity responds to identified security incidents | supply-chain-incident-response.md checkpoints | **Partial** |
| CC7.5 | Entity identifies, develops, and implements remediation activities | Remediation guidance embedded in each checkpoint, fix suggestions in scan output | **Partial** |

---

## CC8 — Change Management

| SOC 2 Control | Control Description | Related Checkpoints | Coverage |
|---|---|---|---|
| CC8.1 | Entity authorizes, designs, develops, configures, documents, tests, approves, and implements changes | **CI/CD Security Pipeline:** ci-security-pipeline.md checkpoints, SA-GHA-01 through SA-GHA-08 (workflow security), pre-commit scanning, PR-gate scanning, dependency lockfile verification **IaC Security:** SA-IAC-01 through SA-IAC-10, SA-AWS-12 (Terraform/CloudFormation), SA-KUBE-01 through SA-KUBE-08, iac-security.md checkpoints **Supply Chain:** supply-chain-security.md (lockfile integrity, signed commits) | **Partial** |

---

## CC9 — Risk Mitigation

| SOC 2 Control | Control Description | Related Checkpoints | Coverage |
|---|---|---|---|
| CC9.1 | Entity identifies, selects, and develops risk mitigation activities | All checkpoints with severity scoring, CVSS v4.0 integration | **Partial** |
| CC9.2 | Entity assesses and manages risks associated with vendors and partners | Dependency scanning, supply-chain-security.md, CVE database lookups | **Partial** |

---

## Additional Criteria — Confidentiality

| SOC 2 Control | Control Description | Related Checkpoints | Coverage |
|---|---|---|---|
| C1.1 | Entity identifies and maintains confidential information | scripts/scanners/secrets.sh, SA-SEC-01 through SA-SEC-03 (secrets detection), API key scanning, SA-GO-12, SA-RS-12, SA-KT-09, SA-SCALA-08, SA-DART-05, SA-SWIFT-08, SA-SH-07 (hardcoded credentials), SA-NEXT-03, SA-NUXT-03 (public env var leaks) | **Full** |
| C1.2 | Entity disposes of confidential information | N/A — data lifecycle management | **N/A** |

---

## Additional Criteria — Availability

| SOC 2 Control | Control Description | Related Checkpoints | Coverage |
|---|---|---|---|
| A1.1 | Entity maintains, monitors, and evaluates current processing capacity | None directly | **N/A** |
| A1.2 | Entity authorizes, designs, develops, implements, operates, and monitors environmental protections | Cloud security checkpoints (SA-AWS-*, SA-GCP-*, SA-AZURE-*) provide supporting evidence only | **Procedural** |
| A1.3 | Entity tests recovery plan procedures | N/A — disaster recovery testing | **N/A** |

---

## Additional Criteria — Processing Integrity

| SOC 2 Control | Control Description | Related Checkpoints | Coverage |
|---|---|---|---|
| PI1.1 | Entity obtains or generates, uses, and communicates relevant quality information | Input validation checkpoints (input-validation.md), SA-17, SA-18, SA-19 (injection and XSS review ensures data integrity) | **Partial** |

---

## Additional Criteria — Privacy

| SOC 2 Control | Control Description | Related Checkpoints | Coverage |
|---|---|---|---|
| P1-P8 | Privacy criteria (notice, choice, collection, use, access, disclosure, quality, monitoring) | LIVE-HDR-REFERRERPOLICY (Referrer-Policy), security-logging.md (log scrubbing of PII), SA-48, SA-ANDROID-10, SA-IOS-10 (sensitive data in logs) | **Partial** |

---

## Coverage Summary

| Coverage Level | Control Count | Percentage |
|---|---|---|
| Full | 7 | ~21% |
| Partial | 15 | ~45% |
| Procedural | 2 | ~6% |
| N/A | 9 | ~27% |

---

## Gap Analysis

The following SOC 2 controls have **no checkpoint coverage** and require purely procedural/organizational evidence:

### Controls with No Coverage (N/A)

1. **CC1.1–CC1.4 (Control Environment)** — Organizational integrity, board oversight, management structure, and competence commitment. These are governance and HR controls with no technical artifact from code scanning.

2. **CC6.4 (Physical Access)** — Physical security controls for data centers and offices. Code scanning cannot address physical access restrictions.

3. **CC6.5 (Asset Decommissioning)** — Discontinuation of protections over decommissioned assets. No automated checkpoint exists for verifying asset retirement.

4. **C1.2 (Confidential Information Disposal)** — Secure deletion and disposal procedures. Code scanning detects secrets but cannot verify disposal.

5. **A1.3 (Recovery Testing)** — Disaster recovery and business continuity testing. Outside the scope of static and runtime analysis.

### Controls with Weak Coverage (Recommended Enhancements)

1. **CC6.2 (Credential Registration)** — Current checkpoints validate authentication implementation but do not specifically verify user registration workflows (e.g., email verification, MFA enrollment). **Recommendation:** Add registration-flow checkpoints.

2. **CC6.3 (Access Modification/Removal)** — IAM checkpoints detect overly broad permissions but do not verify access review cadence or off-boarding procedures. **Recommendation:** Add runtime IAM checks for stale credential detection.

3. **CC7.4–CC7.5 (Incident Response/Remediation)** — supply-chain-incident-response.md provides partial coverage, but formal incident response plan validation is not automated. **Recommendation:** Add IR-* checkpoint series for incident response readiness.

4. **CC8.1 (Change Management)** — CI/CD checkpoints cover security scanning in pipelines but do not verify approval workflows, change documentation, or rollback procedures. **Recommendation:** Add CI-APPROVE-* checkpoints for PR approval policy validation.

5. **CC9.2 (Vendor Risk)** — Dependency scanning identifies known CVEs but does not assess vendor security posture holistically. **Recommendation:** Integrate SBOM (Software Bill of Materials) generation checkpoints.

6. **Privacy Criteria (P1–P8)** — Minimal overlap with code scanning. Organizations requiring SOC 2 + Privacy should supplement with dedicated privacy scanning tools and data mapping exercises.

---

## Implementation Guidance

### Using This Mapping for SOC 2 Audits

1. **Evidence Collection:** Run the killchain scan and export results as JSON. Each finding maps to the checkpoint IDs listed above.

2. **Control Matrices:** Use the checkpoint-to-control mapping to populate your SOC 2 control matrix. Each scan run provides timestamped evidence.

3. **Continuous Monitoring:** Integrate scans into CI/CD pipelines (ci-security-pipeline.md) to demonstrate ongoing control effectiveness for CC4.1 and CC7.1.

4. **Gap Remediation:** Address items in the Gap Analysis section through organizational policies, manual procedures, or additional tooling.

### Cross-References

- **OWASP Top 10:** owasp-top10.md — Maps to CC7.1 vulnerability detection
- **CWE Top 25:** cwe-top25.md — Maps to CC3.2 risk identification
- **CVSS Scoring:** cvss-scoring.md — Maps to CC7.3 event evaluation
- **CVE Database:** cve-database.md — Maps to CC6.8 and CC7.1
- **Supply Chain:** supply-chain-security.md — Maps to CC9.2 vendor risk

---

## Changelog

| Date | Change | Author |
|---|---|---|
| 2026-03-31 | Initial SOC 2 mapping created with all CC, Confidentiality, Availability, Processing Integrity, and Privacy criteria | killchain |
