# NIST SP 800-53 Rev. 5 — Security Audit Checkpoint Mapping

Mapping of the NIST SP 800-53 Rev. 5 controls that a code and configuration scanner can evidence to killchain checkpoints. This reference lets organizations using 800-53 (FedRAMP, FISMA, NIST-aligned programs) show where automated scanning contributes to control evidence.

**Standard:** NIST SP 800-53 Rev. 5, *Security and Privacy Controls for Information Systems and Organizations* (September 2020; update 1 of December 10, 2020)
**Latest release:** Release 5.2.0 (August 27, 2025); the OSCAL catalog checked for this mapping reports version 5.2.0. 5.2.0 adds SA-15(13), SA-24 and SI-02(07) and revises SI-07(12).
**Sources:** https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final (publication page), https://github.com/usnistgov/oscal-content/tree/main/nist.gov/SP800-53/rev5 (OSCAL catalog, control IDs and titles verified against it)
**Scope:** Control IDs and titles below were checked against the catalog. Control text is not reproduced. Enhancements (for example SI-7(1)) are not mapped individually.

**Legend:**
- **Full** — Checkpoints provide automated evidence sufficient for the control's technical part.
- **Partial** — Checkpoints cover part of the control; manual/procedural evidence also required.
- **Supporting** — Checkpoints provide supplementary evidence but do not directly implement the control.
- **N/A** — Control has no meaningful mapping to code or configuration scanning.

Killchain scans source and configuration at rest (plus a dependency sandbox and agent skill scan). It does not observe running systems, so no control is marked Full for something that needs runtime or organizational evidence. Most rows are Partial or Supporting by design.

---

## AC — Access Control

| 800-53 ID | Title | Related Checkpoints | Coverage |
|---|---|---|---|
| AC-2 | Account Management | SA-AWS-08 (AdministratorAccess/PowerUserAccess), SA-GCP-02 (service account key files) — account hygiene in IaC only; lifecycle is organizational | **Supporting** |
| AC-3 | Access Enforcement | SA-API-01 (object-level), SA-API-04 (function-level), SA-LLM-28 (IDOR), SA-LLM-31 (consistent layers), SA-SPRING-01, SA-GRAPHQL-04, SA-AZURE-04, SA-GCP-07; multi-tenant: tenant-isolation.md | **Partial** |
| AC-4 | Information Flow Enforcement | SA-AWS-09, SA-GCP-08, SA-AZURE-06, SA-IAC-09 (open ingress), SA-FE-05 (CORS wildcard), SA-LLM-26 (SSRF) | **Supporting** |
| AC-5 | Separation of Duties | SA-AWS-01 / SA-AWS-08, SA-GCP-01, SA-AZURE-01 (over-broad roles that defeat separation) | **Supporting** |
| AC-6 | Least Privilege | SA-AWS-01, SA-AWS-03, SA-AWS-04, SA-AWS-08, SA-GCP-01, SA-AZURE-01, SA-AZURE-02, SA-IAC-01, SA-IAC-07, SA-KUBE-01, SA-KUBE-03, SA-KUBE-04, SA-KUBE-06, SA-GHA-04, SA-AI-03, SA-AI-LLM-03 | **Partial** |
| AC-17 | Remote Access | SA-SH-04 (SSH host-key checking disabled), SA-GHA-07 (self-hosted runner exposure); remote-access policy is organizational | **Supporting** |

Other AC controls (AC-1, AC-7 through AC-16, AC-18 through AC-25): N/A — policy, session and device handling outside static scanning, except where a framework checkpoint happens to touch them.

---

## AU — Audit and Accountability

| 800-53 ID | Title | Related Checkpoints | Coverage |
|---|---|---|---|
| AU-2 | Event Logging | SA-AWS-11 (CloudTrail multi-region), SA-GCP-10 (audit log exemptions), SA-AZURE-09 (diagnostic settings), security-logging.md | **Partial** |
| AU-3 | Content of Audit Records | security-logging.md, SA-GO-09 (unstructured logging) | **Supporting** |
| AU-9 | Protection of Audit Information | SA-AWS-11 (log file validation), SA-LLM-30 / SA-SH-08 (secrets and sensitive data written to logs and stdout) | **Supporting** |
| AU-12 | Audit Record Generation | SA-AWS-11, SA-GCP-10, SA-AZURE-09, SA-GO-09 | **Partial** |

Other AU controls: N/A (AU-6 review and analysis, AU-11 retention and similar are operational).

---

## CM — Configuration Management

| 800-53 ID | Title | Related Checkpoints | Coverage |
|---|---|---|---|
| CM-2 | Baseline Configuration | iac-security.md, kubernetes-security.md, SA-IAC-01 through SA-IAC-10, SA-KUBE-01 through SA-KUBE-08 (detects deviation from a hardened baseline; does not store the baseline) | **Partial** |
| CM-3 | Configuration Change Control | github-actions-security.md, SA-GHA-01 through SA-GHA-08, ci-security-pipeline.md (CI is where change is gated) | **Supporting** |
| CM-6 | Configuration Settings | SA-AWS-05, SA-AWS-06, SA-AWS-09, SA-AWS-10, SA-GCP-04, SA-GCP-05, SA-GCP-08, SA-AZURE-03, SA-AZURE-06, SA-AZURE-07, SA-AZURE-10, SA-KUBE-01 through SA-KUBE-08, SA-SPRING-03 (actuator exposure), SA-GRAPHQL-01 and SA-GRAPHQL-02 (introspection and debug on) | **Full** |
| CM-7 | Least Functionality | SA-KUBE-05 (host namespaces), SA-KUBE-06 (capabilities), SA-IAC-05 and SA-IAC-06 (privileged mode, Docker socket), SA-SPRING-03, SA-GRAPHQL-01 | **Partial** |
| CM-8 | System Component Inventory | Dependency scanning and lockfile checks (SA-SC-01) enumerate software components; the findings output is not an asset inventory | **Supporting** |
| CM-10 | Software Usage Restrictions | N/A — license compliance is not scanned (no license checkpoints) | **N/A** |
| CM-14 | Signed Components | SA-GHA-03 (action pinned to mutable tag instead of commit SHA), SA-IAC-04 and SA-KUBE-07 (image tag/digest pinning), SA-AI-04 (MCP version pinning) | **Partial** |

Other CM controls: N/A (CM-1, CM-4, CM-5, CM-9, CM-11, CM-12, CM-13 are procedural).

---

## IA — Identification and Authentication

| 800-53 ID | Title | Related Checkpoints | Coverage |
|---|---|---|---|
| IA-2 | Identification and Authentication (Organizational Users) | SA-AWS-02 (AssumeRole without MFA condition), SA-AZURE-04 and SA-GCP-07 (unauthenticated functions); MFA enforcement itself is an IdP setting and is not scanned | **Supporting** |
| IA-5 | Authenticator Management | Secrets: SA-SEC-01 through SA-SEC-04, SA-AWS-07, SA-AWS-12, SA-GCP-06, SA-AZURE-05, SA-GO-12, SA-SH-07, SA-AI-01, SA-KUBE-08, SA-IAC-02, SA-IAC-03, scripts/scanners/secrets.sh. Password storage and token checks: SA-PY-09, SA-PY-10 (weak hashes), SA-LLM-33 (JWT), SA-LLM-35 (constant-time compare), authentication-patterns.md | **Partial** |
| IA-8 | Identification and Authentication (Non-organizational Users) | SA-LLM-33, SA-LLM-35, SA-API-04, authentication-patterns.md | **Supporting** |

Other IA controls: N/A (IA-1, IA-3, IA-4, IA-6 through IA-13 are organizational, device or federation policy).

---

## RA — Risk Assessment

| 800-53 ID | Title | Related Checkpoints | Coverage |
|---|---|---|---|
| RA-3 | Risk Assessment | CVSS v4.0 vectors on every finding (cvss-scoring.md, validated by `findings.schema.json`), severity and verdict model in finding-verification.md. Supports a risk assessment; does not perform one | **Supporting** |
| RA-5 | Vulnerability Monitoring and Scanning | The whole checkpoint set (static scanning), `scripts/security-audit-dispatcher.sh`, dependency scanning (SA-DEP-02) and `dependency-sandbox.sh`, secrets scanning, `dashboard.py` and SARIF export (SARIF 2.1.0) for tracking and feeding other platforms, cve-database.md. Scope is source and configuration at rest; hosts and running services are not scanned | **Partial** |

Other RA controls: N/A (RA-1, RA-2, RA-4, RA-7 through RA-10 are organizational or out of scope).

---

## SA — System and Services Acquisition

| 800-53 ID | Title | Related Checkpoints | Coverage |
|---|---|---|---|
| SA-3 | System Development Life Cycle | ci-security-pipeline.md, automated-scanning.md | **Supporting** |
| SA-8 | Security and Privacy Engineering Principles | Design-level reviews: tenant-isolation.md, resource-exhaustion.md, protocols-and-rpc.md, memory-safety-and-ipc.md; SA-AI-LLM-03 (least privilege for agents) | **Supporting** |
| SA-9 | External System Services | SA-AI-LLM-05 (AI supply chain), agent-skill-scan.md (vetting a skill or MCP server before trust); contractual parts are N/A | **Supporting** |
| SA-10 | Developer Configuration Management | SA-GHA-01 through SA-GHA-08, SA-SC-01 (lock file present), SA-DEP-01 (Dependabot or Renovate configured) | **Supporting** |
| SA-11 | Developer Testing and Evaluation | Static analysis (the checkpoint set), `evals/` fixture pairs (vulnerable and safe), SA-SAST-01 and SA-SAST-02 (SAST wired into CI), SA-DEP-02, SA-DEP-03, hunter/verifier model with refutation (finding-verification.md). No dynamic testing and no flaw-remediation tracking | **Partial** |
| SA-15 | Development Process, Standards, and Tools | ci-security-pipeline.md, SA-SAST-01, SA-SAST-02, SA-DEP-01 through SA-DEP-03, SA-GHA-* (the CI definition is the development tooling) | **Partial** |
| SA-22 | Unsupported System Components | SA-DEP-01 (update automation), `/killchain isitdeadyet` mode (abandoned and deprecated dependencies; requires the third-party isitdeadyet.dev Pro plan), SA-KUBE-07 and SA-IAC-04 (unpinned images), cve-database.md. Dependency scan covers libraries, not OS or firmware | **Partial** |
| SA-24 | Design For Cyber Resiliency | resource-exhaustion.md, SA-LLM-29, SA-API-03 (resource limits); resiliency design is otherwise organizational | **Supporting** |

Other SA controls (SA-1, SA-2, SA-4 acquisition, SA-5, SA-16, SA-17, SA-20, SA-21, and related): N/A.

---

## SC — System and Communications Protection

| 800-53 ID | Title | Related Checkpoints | Coverage |
|---|---|---|---|
| SC-5 | Denial-of-service Protection | SA-GRAPHQL-03 (no depth/complexity limit), SA-GRAPHQL-05 (batching), SA-GRAPHQL-07 (unbounded lists), SA-API-03, SA-LLM-29, SA-LLM-37 (regex backtracking), SA-AI-LLM-09 (unbounded LLM consumption), resource-exhaustion.md | **Partial** |
| SC-7 | Boundary Protection | SA-AWS-09, SA-GCP-08, SA-AZURE-06, SA-AZURE-10, SA-IAC-08, SA-IAC-09, SA-KUBE-05, SA-KUBE-02 | **Partial** |
| SC-8 | Transmission Confidentiality and Integrity | SA-GO-06 (TLS verification disabled), SA-GO-11 (TLS 1.0/1.1), SA-SH-03 (curl -k, wget no-check), SA-LLM-23, SA-LLM-24 (security headers), security-headers.md, protocols-and-rpc.md | **Partial** |
| SC-12 | Cryptographic Key Establishment and Management | SA-AWS-10 (KMS rotation), SA-AZURE-07 (Key Vault purge protection), SA-GCP-09 (KMS key open to allUsers), SA-SEC-* and secrets.sh (keys in source), api-key-encryption.md. Key lifecycle is organizational | **Partial** |
| SC-13 | Cryptographic Protection | SA-PY-09, SA-PY-10 (MD5, SHA1), SA-JS-05 and SA-GO-07 (non-crypto RNG), SA-LLM-23, SA-LLM-39 (post-quantum readiness, crypto agility), SA-PY-20 and SA-GO-13 (pre-standard and curve-preference PQ issues), cryptography-guide.md. Does not verify FIPS validation of a module | **Partial** |
| SC-23 | Session Authenticity | SA-LLM-25 (CSRF), SA-LLM-33 (JWT), SA-SPRING-04 (CSRF disabled), SA-GRAPHQL-06, SA-LLM-34 (Host header trust) | **Partial** |
| SC-28 | Protection of Information at Rest | SA-AWS-05, SA-AWS-06 (S3 exposure), SA-GCP-04, SA-AZURE-03 (public storage), SA-AWS-10, SA-FE-04 (secrets in localStorage), SA-KUBE-08. Detects exposure and missing key rotation; does not confirm encryption is enabled for every store | **Partial** |
| SC-39 | Process Isolation | SA-KUBE-01 through SA-KUBE-06, SA-IAC-05, SA-IAC-06, memory-safety-and-ipc.md | **Supporting** |

Other SC controls: N/A.

---

## SI — System and Information Integrity

| 800-53 ID | Title | Related Checkpoints | Coverage |
|---|---|---|---|
| SI-2 | Flaw Remediation | Dependency scanning (SA-DEP-02), SA-DEP-01 (automated update PRs), `dependency-sandbox.sh` (test a bump before adopting), findings.json with fix guidance and SARIF for tracking. Patch deployment and timelines are organizational | **Partial** |
| SI-3 | Malicious Code Protection | agent-skill-scan.md and `scripts/skill-scan.sh` (vet an agent skill or MCP server), `dependency-sandbox.sh` (install and observe a package), SA-GHA-08 and SA-SH-02 (remote script piped to shell), SA-AI-03, SA-AI-04. Not a host anti-malware control | **Supporting** |
| SI-4 | System Monitoring | N/A — runtime monitoring is not performed | **N/A** |
| SI-7 | Software, Firmware, and Information Integrity | SA-GHA-03, SA-GHA-08, SA-IAC-04, SA-KUBE-07, SA-AI-04, SA-SC-01 (pinning and lock files), SA-PY-01 and SA-LLM-21 (insecure deserialization), SA-SPRING-08, deserialization-prevention.md, supply-chain-security.md | **Partial** |
| SI-10 | Information Input Validation | Injection: SA-PY-07, SA-PY-08, SA-GO-03 (SQL), SA-PY-04, SA-PY-05, SA-GO-04 (command), SA-JS-01, SA-JS-02, SA-PY-02 (code and DOM), SA-LLM-27, SA-LLM-36, SA-LLM-26 (SSRF), SA-GO-05 (path); input-validation.md, path-traversal-prevention.md, xxe-prevention.md, file-upload-security.md, protocols-and-rpc.md | **Full** |
| SI-11 | Error Handling | SA-LLM-30, SA-API-06, SA-GRAPHQL-02, SA-SPRING-03 (verbose errors and internals exposed) | **Partial** |
| SI-16 | Memory Protection | SA-GO-01 (unsafe package), memory-safety-and-ipc.md. Memory protections (ASLR, DEP) are build and OS settings, not scanned | **Supporting** |

Other SI controls (SI-1, SI-5, SI-6, SI-8, SI-12 and others): N/A.

---

## SR — Supply Chain Risk Management

| 800-53 ID | Title | Related Checkpoints | Coverage |
|---|---|---|---|
| SR-3 | Supply Chain Controls and Processes | supply-chain-security.md, SA-DEP-01 through SA-DEP-03, SA-SC-01, SA-SC-02 (wildcard versions), SA-GHA-03, SA-AI-04 | **Partial** |
| SR-4 | Provenance | supply-chain-security.md (package integrity, lock files, signatures guidance); killchain does not generate an SBOM | **Supporting** |
| SR-5 | Acquisition Strategies, Tools, and Methods | N/A — contractual and procurement | **N/A** |
| SR-6 | Supplier Assessments and Reviews | agent-skill-scan.md, SA-AI-LLM-05 (vetting a skill, MCP server or AI dependency); supplier assessment in general is organizational | **Supporting** |
| SR-11 | Component Authenticity | SA-GHA-03, SA-IAC-04, SA-KUBE-07, SA-AI-04 (pinned, verifiable components), supply-chain-security.md | **Supporting** |

Other SR controls (SR-1, SR-2, SR-7 through SR-10, SR-12): N/A. SR-9 (tamper resistance) and SR-10 (inspection of systems or components) are hardware-oriented.

---

## Families Not Mapped

- **AT** Awareness and Training: N/A.
- **CA** Assessment, Authorization, and Monitoring: N/A (killchain output can be an input to CA-2 and CA-8 assessments, but is not one).
- **CP** Contingency Planning: N/A.
- **IR** Incident Response: N/A (supply-chain-incident-response.md is a playbook, not evidence of an IR capability).
- **MA** Maintenance: N/A.
- **MP** Media Protection: N/A.
- **PE** Physical and Environmental Protection: N/A.
- **PL** Planning: N/A.
- **PM** Program Management: N/A.
- **PS** Personnel Security: N/A.
- **PT** Personally Identifiable Information Processing and Transparency: N/A (see compliance-gdpr.md for privacy-related checks).

---

## Coverage Summary

Counts are of the controls listed in the tables above (not of every 800-53 control).

| Coverage Level | Controls |
|---|---|
| Full | 2 (CM-6, SI-10) |
| Partial | 23 |
| Supporting | 22 |
| N/A | 3 (CM-10, SI-4, SR-5) |
| **Total listed** | **50** |

The two Full rows are the technical-configuration and input-validation controls. Every other row needs procedural, runtime or organizational evidence alongside the scan.

---

## Gap Analysis

1. **No runtime evidence.** SI-4 (system monitoring) and runtime AU, SC and IA controls cannot be evidenced from source and configuration alone.
2. **No license scanning.** CM-10 is N/A.
3. **No SBOM generation.** CM-8 and SR-4 get only dependency-scan and lock-file evidence.
4. **No FIPS-module verification.** SC-13 evidence shows algorithm choices, not validated modules.
5. **No dynamic testing.** SA-11 evidence is static plus the verifier's trace; a DAST or penetration-test record must come from elsewhere.
6. **Cloud posture is checked as code.** SC-7, SC-28 and AC-6 cloud rows read IaC and policy files, not live account state.
7. **Organizational families** (AT, CP, IR, PS, PE, PL, PM and most of CA) are outside scope.

---

## How to Use This in an Audit

1. Run `/killchain` on the repository and keep `findings.json`; run `dashboard.py findings.json --sarif` to produce `findings.sarif` if the control owner tracks findings in a SARIF-aware platform.
2. For each control in scope, take the checkpoint IDs in its row and list the confirmed findings and the clean results for those IDs. A checkpoint with no hits is evidence only for the files and languages it covers.
3. Pair every **Partial** and **Supporting** row with the procedural or runtime evidence its row names.
4. Do not claim a control as satisfied on the strength of this mapping. It shows which checkpoints give evidence; the assessor decides sufficiency.
5. Record scan date and killchain version with the evidence. Control text and release should be rechecked at https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final since 800-53 releases new minor updates.

---

## Cross-References

| Related Standard | Mapping Document |
|---|---|
| NIST CSF 2.0 | compliance-nist-csf.md |
| ISO/IEC 27001:2022 | compliance-iso27001.md |
| SOC 2 | compliance-soc2.md |
| PCI DSS | compliance-pci-dss.md |
| CIS Controls v8.1 | compliance-cis-controls.md |
| CVSS v4.0 | cvss-scoring.md |

---

## Changelog

| Date | Change | Author |
|---|---|---|
| 2026-12-09 | Initial NIST SP 800-53 Rev. 5 (Release 5.2.0) mapping for AC, AU, CM, IA, RA, SA, SC, SI, SR | killchain |
