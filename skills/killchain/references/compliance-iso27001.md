# ISO 27001:2022 Annex A Controls — Security Audit Checkpoint Mapping

Mapping of ISO/IEC 27001:2022 Annex A controls to the 592 killchain checkpoints. This reference enables organizations pursuing or maintaining ISO 27001 certification to demonstrate how automated code and runtime scanning contributes to control implementation.

**Standard:** ISO/IEC 27001:2022 (third edition, published October 2022)
**Annex A Structure:** 4 themes, 93 controls (reduced from 114 in 2013 revision)

**Legend:**
- **Full** — Checkpoints provide automated evidence sufficient for the control.
- **Partial** — Checkpoints cover part of the control; manual/procedural evidence also required.
- **Supporting** — Checkpoints provide supplementary evidence but do not directly implement the control.
- **N/A** — Control has no meaningful mapping to code or runtime scanning.

---

## A.5 — Organizational Controls (37 controls)

Most organizational controls are policy and governance focused. Code scanning provides supporting evidence for a subset.

| ISO 27001 Control | Control Title | Related Checkpoints | Coverage |
|---|---|---|---|
| A.5.1 | Policies for information security | N/A — policy documentation | **N/A** |
| A.5.2 | Information security roles and responsibilities | N/A — organizational structure | **N/A** |
| A.5.3 | Segregation of duties | SA-AWS-01 (IAM least privilege), SA-GCP-01 (role separation), SA-AZURE-01 (RBAC) — detect excessive permissions that violate SoD | **Supporting** |
| A.5.4 | Management responsibilities | N/A — management oversight | **N/A** |
| A.5.5 | Contact with authorities | N/A — procedural | **N/A** |
| A.5.6 | Contact with special interest groups | N/A — procedural | **N/A** |
| A.5.7 | Threat intelligence | CVE database (cve-database.md), CWE Top 25 (cwe-top25.md), modern-attacks.md, supply-chain-security.md — automated threat intelligence integration | **Partial** |
| A.5.8 | Information security in project management | CI/CD security pipeline checkpoints — security gates in development projects | **Supporting** |
| A.5.9 | Inventory of information and other associated assets | N/A — asset inventory | **N/A** |
| A.5.10 | Acceptable use of information and other associated assets | N/A — usage policies | **N/A** |
| A.5.11 | Return of assets | N/A — HR/physical | **N/A** |
| A.5.12 | Classification of information | scripts/scanners/secrets.sh, SA-SEC-01 through SA-SEC-03 (secrets in code), SA-NEXT-03 (NEXT_PUBLIC_ secrets), SA-NUXT-03 (runtimeConfig.public secrets) | **Supporting** |
| A.5.13 | Labelling of information | N/A — data labelling procedures | **N/A** |
| A.5.14 | Information transfer | LIVE-TLS-NOSSL, LIVE-TLS-VERSION (secure transfer channels), LIVE-HDR-HSTS, SA-GO-06, SA-GO-11, SA-SH-03, SA-KT-04, SA-IOS-02, SA-ANDROID-05 (TLS verification and cleartext), cryptography-guide.md | **Partial** |
| A.5.15 | Access control | See A.8.5 below — authentication and authorization checkpoints | **Partial** |
| A.5.16 | Identity management | SA-SPRING-01 (permitAll scope), SA-DOTNET-01 (auth middleware ordering), SA-AWS-02 (AssumeRole conditions), SA-GCP-02 (service account key files), SA-AZURE-01 (role assignments) | **Supporting** |
| A.5.17 | Authentication information | SA-23, SA-24, SA-PY-09, SA-JAVA-08, SA-LARAVEL-06 (weak password hashing), cryptography-guide.md (bcrypt, argon2), authentication-patterns.md, SA-04 through SA-06, scripts/scanners/secrets.sh, SA-SEC-01 through SA-SEC-03, SA-GO-12, SA-RS-12, SA-KT-09, SA-SCALA-08, SA-DART-05, SA-SWIFT-08, SA-SH-07 (hardcoded credentials) | **Partial** |
| A.5.18 | Access rights | SA-AWS-01 (IAM policies), SA-GCP-01 (IAM bindings), SA-AZURE-01 (RBAC), SA-40, SA-LLM-28, SA-LLM-38 (IDOR and permission-change review) | **Partial** |
| A.5.19 | Information security in supplier relationships | supply-chain-security.md, dependency scanning checkpoints | **Partial** |
| A.5.20 | Addressing information security within supplier agreements | N/A — contractual | **N/A** |
| A.5.21 | Managing information security in the ICT supply chain | supply-chain-security.md, SA-DEP-01, SA-DEP-02 (dependency update and vulnerability scanning), SA-SC-01, SA-SC-02 (lockfile integrity), SA-14, SA-15, SA-AI-04 (MCP server pinning) | **Partial** |
| A.5.22 | Monitoring, review, and change management of supplier services | Dependency scanning (continuous CVE monitoring of third-party packages) | **Supporting** |
| A.5.23 | Information security for use of cloud services | SA-AWS-* (12 AWS checkpoints), SA-GCP-* (10 GCP checkpoints), SA-AZURE-* (10 Azure checkpoints), iac-security.md | **Full** |
| A.5.24 | Information security incident management planning and preparation | supply-chain-incident-response.md | **Supporting** |
| A.5.25 | Assessment and decision on information security events | CVSS v4.0 scoring (cvss-scoring.md), severity classification | **Partial** |
| A.5.26 | Response to information security incidents | supply-chain-incident-response.md — response playbooks | **Supporting** |
| A.5.27 | Learning from information security incidents | N/A — post-incident review process | **N/A** |
| A.5.28 | Collection of evidence | Scan output (JSON/structured) provides timestamped, reproducible evidence | **Partial** |
| A.5.29 | Information security during disruption | N/A — business continuity | **N/A** |
| A.5.30 | ICT readiness for business continuity | N/A — business continuity / redundancy is an infrastructure operations concern | **N/A** |
| A.5.31 | Legal, statutory, regulatory, and contractual requirements | This compliance mapping document itself supports this control | **Supporting** |
| A.5.32 | Intellectual property rights | N/A — legal/licensing (though dependency license scanning could be added) | **N/A** |
| A.5.33 | Protection of records | Security logging checkpoints (log integrity, tamper prevention) | **Supporting** |
| A.5.34 | Privacy and protection of PII | security-logging.md (PII in logs), SA-48, SA-ANDROID-10, SA-IOS-10 (sensitive data in logs), LIVE-HDR-REFERRERPOLICY (Referrer-Policy) | **Supporting** |
| A.5.35 | Independent review of information security | N/A — audit process | **N/A** |
| A.5.36 | Compliance with policies, rules, and standards for information security | All checkpoint scans verify compliance with security standards | **Partial** |
| A.5.37 | Documented operating procedures | N/A — documentation | **N/A** |

---

## A.6 — People Controls (8 controls)

People controls address HR security and are largely outside the scope of code scanning.

| ISO 27001 Control | Control Title | Related Checkpoints | Coverage |
|---|---|---|---|
| A.6.1 | Screening | N/A — HR background checks | **N/A** |
| A.6.2 | Terms and conditions of employment | N/A — contractual/HR | **N/A** |
| A.6.3 | Information security awareness, education, and training | Checkpoint descriptions and remediation guidance serve as developer education | **Supporting** |
| A.6.4 | Disciplinary process | N/A — HR | **N/A** |
| A.6.5 | Responsibilities after termination or change of employment | N/A — HR | **N/A** |
| A.6.6 | Confidentiality or non-disclosure agreements | N/A — legal | **N/A** |
| A.6.7 | Remote working | N/A — organizational policy | **N/A** |
| A.6.8 | Information security event reporting | Security logging checkpoints, CVSS scoring output — supports event reporting workflows | **Supporting** |

---

## A.7 — Physical Controls (14 controls)

Physical controls are not addressable by code scanning.

| ISO 27001 Control | Control Title | Related Checkpoints | Coverage |
|---|---|---|---|
| A.7.1 | Physical security perimeters | N/A | **N/A** |
| A.7.2 | Physical entry | N/A | **N/A** |
| A.7.3 | Securing offices, rooms, and facilities | N/A | **N/A** |
| A.7.4 | Physical security monitoring | N/A | **N/A** |
| A.7.5 | Protecting against physical and environmental threats | N/A | **N/A** |
| A.7.6 | Working in secure areas | N/A | **N/A** |
| A.7.7 | Clear desk and clear screen | N/A | **N/A** |
| A.7.8 | Equipment siting and protection | N/A | **N/A** |
| A.7.9 | Security of assets off-premises | SA-ANDROID-06 (mobile debuggable), SA-ANDROID-04, SA-IOS-01 (mobile secret storage) — limited overlap for mobile device security | **Supporting** |
| A.7.10 | Storage media | N/A | **N/A** |
| A.7.11 | Supporting utilities | N/A | **N/A** |
| A.7.12 | Cabling security | N/A | **N/A** |
| A.7.13 | Equipment maintenance | N/A | **N/A** |
| A.7.14 | Secure disposal or re-use of equipment | N/A | **N/A** |

---

## A.8 — Technological Controls (34 controls)

This is the primary mapping area. Most checkpoints map to controls in this theme.

| ISO 27001 Control | Control Title | Related Checkpoints | Coverage |
|---|---|---|---|
| A.8.1 | User endpoint devices | SA-ANDROID-* (Android security checkpoints), SA-IOS-* (iOS security checkpoints), SA-ANDROID-06 (debuggable), SA-IOS-09 (binary protections) | **Partial** |
| A.8.2 | Privileged access rights | SA-AWS-01 (IAM wildcard `*`), SA-AWS-04 (iam:PassRole), SA-AWS-08 (AdministratorAccess), SA-GCP-01 (primitive roles owner/editor), SA-GCP-02 (service account key files), SA-AZURE-01 (Owner/Contributor) | **Full** |
| A.8.3 | Information access restriction | SA-SPRING-01 (permitAll scope), SA-SPRING-05 (@PreAuthorize needs @EnableMethodSecurity), SA-DOTNET-03 ([AllowAnonymous]), SA-BLAZOR-04 ([Authorize] with prerender), SA-NEST-01 (guard ordering), SA-RAILS-01 (mass assignment), SA-40, SA-LLM-28, SA-API-01, SA-API-04 | **Full** |
| A.8.4 | Access to source code | scripts/scanners/secrets.sh, SA-SEC-01 through SA-SEC-03, SA-02, SA-03 (secrets in VCS — API keys, tokens, passwords in source), SA-GO-12, SA-RS-12, SA-KT-09, SA-SCALA-08, SA-DART-05, SA-SWIFT-08, SA-SH-07 (hardcoded credentials), SA-NEXT-03 (NEXT_PUBLIC_ exposure), SA-NUXT-03 | **Partial** |
| A.8.5 | Secure authentication | **Password Hashing:** SA-23, SA-24, SA-PY-09, SA-JAVA-08, SA-LARAVEL-06, cryptography-guide.md **Session Management:** SA-EXPRESS-04, SA-DJANGO-05, SA-DJANGO-06, SA-FLASK-05 **JWT/Token:** SA-FASTAPI-06, SA-KTOR-03, SA-LLM-33, SA-SPRING-01 **MFA:** SA-AWS-02 (AssumeRole MFA condition) **Cookie Security:** LIVE-COOKIE-SECURE, LIVE-COOKIE-HTTPONLY, LIVE-COOKIE-SAMESITE, LIVE-CORS-CREDS (credentials) | **Full** |
| A.8.6 | Capacity management | SA-LLM-29, SA-LLM-40 (resource limits), SA-API-03 (rate limiting) | **Supporting** |
| A.8.7 | Protection against malware | Dependency scanning (malicious package detection), supply-chain-security.md (typosquatting, dependency confusion), CVE database | **Partial** |
| A.8.8 | Management of technical vulnerabilities | **All vulnerability scanning checkpoints (592)**, CVE database integration (cve-database.md), CVSS v4.0 scoring (cvss-scoring.md), CWE Top 25 mapping (cwe-top25.md), automated-scanning.md | **Full** |
| A.8.9 | Configuration management | **IaC Security:** SA-IAC-01 through SA-IAC-10, SA-AWS-12 (Terraform/CloudFormation), SA-KUBE-01 through SA-KUBE-08, SA-GHA-01 through SA-GHA-08, iac-security.md **Cloud Config:** SA-AWS-09 (security groups), SA-AWS-05, SA-AWS-06 (S3 bucket policies), SA-GCP-08 (firewall rules), SA-AZURE-06 (NSG rules) **Framework Config:** SA-DJANGO-03 (DEBUG=True), SA-FLASK-04 (debug mode), SA-SPRING-03 (actuator exposure), SA-LARAVEL-05 (APP_DEBUG), SA-WP-08, SA-DRUPAL-06, SA-JOOMLA-04, SA-GRAPHQL-02 | **Full** |
| A.8.10 | Information deletion | N/A — data lifecycle management | **N/A** |
| A.8.11 | Data masking | scripts/scanners/secrets.sh, SA-SEC-01 through SA-SEC-03 (detect unmasked secrets), SA-EX-04, SA-SH-08 (secrets in logs), security-logging.md (PII/credential masking in logs) | **Supporting** |
| A.8.12 | Data leakage prevention | scripts/scanners/secrets.sh, SA-SEC-01 through SA-SEC-03 (secrets in source code), SA-GO-12, SA-RS-12, SA-KT-09, SA-SCALA-08, SA-DART-05, SA-SWIFT-08, SA-SH-07, SA-NEXT-03, SA-NUXT-03 (public env exposure), SA-FE-04 (sensitive data in localStorage), SA-ANDROID-10, SA-IOS-10, security-logging.md (sensitive data in logs), LIVE-HDR-REFERRERPOLICY (Referrer-Policy — URL leakage) | **Full** |
| A.8.13 | Information backup | N/A — backup procedures | **N/A** |
| A.8.14 | Redundancy of information processing facilities | N/A — business continuity / redundancy is an infrastructure operations concern | **N/A** |
| A.8.15 | Logging | **Application Logging:** SA-48 (log injection), SA-GO-09 (unstructured logging), SA-EX-04, SA-ANDROID-10, SA-IOS-10, SA-SH-08, SA-DART-10 (sensitive data in logs), security-logging.md (comprehensive logging guide) **Cloud Logging:** SA-AWS-11 (CloudTrail), SA-GCP-10 (audit log exemptions), SA-AZURE-09 (diagnostic settings) | **Full** |
| A.8.16 | Monitoring activities | **Runtime Monitoring:** LIVE-HDR-* (header checks), LIVE-TLS-NOSSL, LIVE-TLS-VERSION (TLS checks), LIVE-CORS-WILDCARD, LIVE-CORS-CREDS (CORS checks), LIVE-COOKIE-* (cookie flags) **Cloud Monitoring:** SA-AWS-11, SA-GCP-10, SA-AZURE-09 (audit log configuration) **CI/CD Monitoring:** CI security pipeline continuous scanning | **Partial** |
| A.8.17 | Clock synchronization | N/A — infrastructure NTP configuration | **N/A** |
| A.8.18 | Use of privileged utility programs | SA-NODE-01 (child_process), SA-PY-04, SA-PY-05 (subprocess/os.system), SA-JAVA-07 (Runtime.exec), SA-GO-04 (os/exec), SA-CS-05, SA-RB-03, SA-RS-07 — detect unsafe invocation of system utilities | **Partial** |
| A.8.19 | Installation of software on operational systems | Dependency lockfile verification, supply-chain-security.md (package integrity) | **Supporting** |
| A.8.20 | Networks security | SA-AWS-09 (security groups), SA-GCP-08 (VPC firewall), SA-AZURE-06 (NSG), SA-IAC-09, SA-KUBE-05, LIVE-TLS-NOSSL, LIVE-TLS-VERSION (transport security) | **Partial** |
| A.8.21 | Security of network services | LIVE-TLS-VERSION (TLS version), LIVE-TLS-NOSSL (no HTTPS), LIVE-HDR-HSTS, LIVE-CORS-WILDCARD, LIVE-CORS-CREDS (CORS configuration) | **Partial** |
| A.8.22 | Segregation of networks | SA-AWS-09 (security group isolation), SA-GCP-08 (VPC firewall), SA-AZURE-06 (NSG subnet rules), SA-IAC-09, SA-KUBE-05 | **Partial** |
| A.8.23 | Web filtering | LIVE-HDR-CSP (Content-Security-Policy), LIVE-CORS-WILDCARD (origin restrictions) | **Supporting** |
| A.8.24 | Use of cryptography | **Cryptographic Algorithms:** SA-23, SA-24, SA-47, SA-PY-09, SA-PY-10, SA-JAVA-08, SA-JAVA-10, SA-CS-06, SA-CS-09, SA-NODE-12, SA-RB-12, SA-IOS-08, SA-KT-08, SA-LLM-23 (weak algorithm detection — MD5, SHA1, DES, ECB), SA-LLM-39, SA-PY-20, SA-JAVA-13 (post-quantum readiness), cryptography-guide.md (full reference) **TLS:** LIVE-TLS-VERSION (minimum TLS version), SA-GO-11 **Password Hashing:** SA-23, SA-24, SA-LARAVEL-06 **Key Management:** scripts/scanners/secrets.sh, SA-SEC-01 through SA-SEC-03 (keys in source), api-key-encryption.md | **Full** |
| A.8.25 | Secure development life cycle | **All code scanning checkpoints integrated into SDLC:** CI/CD security pipeline (ci-security-pipeline.md), pre-commit hooks, PR-gate scans, OWASP Top 10 coverage (owasp-top10.md), CWE Top 25 coverage (cwe-top25.md), automated-scanning.md | **Full** |
| A.8.26 | Application security requirements | **OWASP Top 10:** owasp-top10.md (all 10 categories mapped to checkpoints) **Injection Prevention:** SA-17 (SQL injection review), SA-PY-07, SA-JAVA-05, SA-CS-03, SA-GO-03 (SQL injection), SA-25 through SA-28, SA-PY-04, SA-NODE-01 (command injection), SA-18, SA-08 (XXE) **Input Validation:** input-validation.md, SA-19, SA-13, SA-FE-01 (XSS prevention) **Authentication/Authorization:** SA-20, SA-LLM-31, SA-LLM-28, authentication-patterns.md **Session Management:** SA-EXPRESS-04, SA-DJANGO-06, SA-LLM-33 | **Full** |
| A.8.27 | Secure system architecture and engineering principles | Cloud security architecture: SA-AWS-* (IAM, network exposure, KMS), SA-GCP-*, SA-AZURE-*, defense-in-depth via layered checkpoints | **Partial** |
| A.8.28 | Secure coding | **All language-specific checkpoints:** SA-JS-* (JavaScript/TypeScript), SA-PY-* (Python), SA-JAVA-* (Java), SA-CS-* (C#), SA-GO-* (Go), SA-RS-* (Rust), SA-RB-* (Ruby), SA-NODE-* (Node.js) **All framework-specific checkpoints:** SA-REACT-*, SA-NEXT-*, SA-VUE-*, SA-ANG-*, SA-NUXT-*, SA-DJANGO-*, SA-FLASK-*, SA-FASTAPI-*, SA-SPRING-*, SA-DOTNET-*, SA-BLAZOR-*, SA-GIN-*, SA-RAILS-*, SA-EXPRESS-*, SA-NEST-* **All CMS checkpoints:** SA-WP-*, SA-DRUPAL-*, SA-JOOMLA-* **Language feature references:** php-security-features.md, javascript-typescript-security-features.md, python-security-features.md, java-security-features.md, csharp-security-features.md, go-security-features.md, rust-security-features.md, ruby-security-features.md, nodejs-security-features.md | **Full** |
| A.8.29 | Security testing in development and acceptance | All static checkpoints in checkpoints.yaml, all LIVE-* checkpoints (runtime testing), CVSS scoring, CI/CD integration | **Full** |
| A.8.30 | Outsourced development | supply-chain-security.md, dependency scanning, SA-DEP-01, SA-DEP-02, SA-SC-01 | **Supporting** |
| A.8.31 | Separation of development, test, and production environments | SA-DJANGO-03 (DEBUG=True in production), SA-FLASK-04 (debug mode), SA-SPRING-03 (actuator exposed), SA-LARAVEL-05 (APP_DEBUG), SA-ANDROID-06 (debuggable in release) | **Partial** |
| A.8.32 | Change management | CI/CD security pipeline checkpoints, lockfile integrity, supply-chain-security.md | **Supporting** |
| A.8.33 | Test information | N/A — test data management | **N/A** |
| A.8.34 | Protection of information systems during audit testing | N/A — audit procedures | **N/A** |

---

## Coverage Summary by Theme

| Theme | Total Controls | Full | Partial | Supporting | N/A |
|---|---|---|---|---|---|
| A.5 Organizational | 37 | 1 | 10 | 10 | 16 |
| A.6 People | 8 | 0 | 0 | 2 | 6 |
| A.7 Physical | 14 | 0 | 0 | 1 | 13 |
| A.8 Technological | 34 | 12 | 10 | 6 | 6 |
| **Total** | **93** | **13** | **20** | **19** | **41** |

### Coverage by Level

| Coverage Level | Count | Percentage |
|---|---|---|
| Full | 13 | 14.0% |
| Partial | 20 | 21.5% |
| Supporting | 19 | 20.4% |
| N/A | 41 | 44.1% |
| **Addressable (Full + Partial + Supporting)** | **52** | **55.9%** |

---

## Gap Analysis

### Controls with No Coverage — Organizational (A.5)

These controls require policies, procedures, and organizational commitments that cannot be verified by code scanning:

1. **A.5.1 (Security Policies)** — Requires documented security policy. **Recommendation:** Reference this checkpoint mapping as evidence that technical policy is enforced via automation.

2. **A.5.2 (Roles and Responsibilities)** — Organizational chart and RACI. No technical analog.

3. **A.5.4 (Management Responsibilities)** — Management commitment evidence. No technical analog.

4. **A.5.5–A.5.6 (Contact with Authorities/Groups)** — Procedural contacts. No technical analog.

5. **A.5.9–A.5.11 (Asset Inventory/Use/Return)** — Asset management lifecycle. **Recommendation:** Add SBOM generation checkpoints to partially address A.5.9.

6. **A.5.13 (Information Labelling)** — Data classification labels. No technical analog.

7. **A.5.20 (Supplier Agreements)** — Contractual requirements. No technical analog.

8. **A.5.27 (Learning from Incidents)** — Post-incident review. No technical analog.

9. **A.5.29 (Security During Disruption)** — Business continuity. No technical analog.

10. **A.5.32 (Intellectual Property)** — License compliance. **Recommendation:** Add license scanning checkpoints (a new LICENSE series) to address open-source license compliance.

11. **A.5.35 (Independent Review)** — Audit process. No technical analog.

12. **A.5.37 (Documented Procedures)** — Operational documentation. No technical analog.

### Controls with No Coverage — People (A.6)

All people controls except A.6.3 and A.6.8 have no coverage. These are HR and legal controls by nature.

### Controls with No Coverage — Physical (A.7)

All 14 physical controls except A.7.9 (limited mobile device overlap) have no coverage. This is expected — code scanning cannot address physical security.

### Controls with No Coverage — Technological (A.8)

1. **A.8.10 (Information Deletion)** — Secure data deletion/retention. **Recommendation:** Add checkpoints for detecting missing data retention/deletion logic in database operations.

2. **A.8.13 (Information Backup)** — Backup verification. **Recommendation:** Add AWS, GCP and Azure backup checkpoints for backup configuration validation.

3. **A.8.17 (Clock Synchronization)** — NTP configuration. Outside code scanning scope.

4. **A.8.33 (Test Information)** — Test data protection. **Recommendation:** Add checkpoints detecting production data in test fixtures.

5. **A.8.34 (Audit Testing Protection)** — Audit procedures. Outside scope.

### Recommended New Checkpoint Series

| Proposed Series | ISO 27001 Control | Description |
|---|---|---|
| LICENSE (new series) | A.5.32 | Open-source license compliance scanning |
| SBOM (new series) | A.5.9 | Software Bill of Materials generation |
| BACKUP (new series) | A.8.13 | Cloud backup configuration validation |
| RETENTION (new series) | A.8.10 | Data retention/deletion logic verification |
| TESTDATA (new series) | A.8.33 | Production data in test fixture detection |

---

## Cross-References

| Related Standard | Mapping Document |
|---|---|
| SOC 2 Trust Services Criteria | compliance-soc2.md |
| NIST CSF 2.0 | compliance-nist-csf.md |
| OWASP Top 10 | owasp-top10.md |
| CWE Top 25 | cwe-top25.md |
| CVSS v4.0 | cvss-scoring.md |

---

## Changelog

| Date | Change | Author |
|---|---|---|
| 2026-03-31 | Initial ISO 27001:2022 Annex A mapping created covering all 93 controls across 4 themes | killchain |
