# CIS Critical Security Controls v8.1 — Security Audit Checkpoint Mapping

Mapping of the CIS Critical Security Controls (CIS Controls) v8.1 to killchain checkpoints. This reference lets organizations working to CIS Controls show where automated code and configuration scanning gives evidence, per safeguard and per Implementation Group.

**Standard:** CIS Critical Security Controls Version 8.1 (August 2024), 18 Controls and 153 Safeguards
**Sources:** https://www.cisecurity.org/controls/v8-1 (version), https://www.cisecurity.org/controls/cis-controls-list (the 18 control titles), CIS Controls v8.1 guide PDF (August 2024; safeguard IDs, titles and IG membership read from the PDF text, as mirrored at https://omnisoc.iu.edu/resources/crosswalks/cis_controls__v8.1_guide__2024_0801.pdf; the same file is distributed from https://www.cisecurity.org/controls/v8-1 after registration)
**Scope:** Only safeguards where killchain gives evidence are listed. Safeguard text is not reproduced. The CIS Controls are licensed CC BY-NC-ND 4.0; this file only references IDs and titles.

**Legend:**
- **Full** — Checkpoints provide automated evidence sufficient for the safeguard's technical part.
- **Partial** — Checkpoints cover part of the safeguard; manual/procedural evidence also required.
- **Supporting** — Checkpoints provide supplementary evidence but do not directly implement the safeguard.
- **N/A** — Safeguard has no meaningful mapping to code or configuration scanning.

**Implementation Groups:** IG1 = essential cyber hygiene, IG2 adds to IG1, IG3 adds to IG2. IG1/IG2/IG3 in the tables is the lowest group in which CIS places the safeguard (for example "IG1" means it is in IG1, IG2 and IG3). Killchain does not decide which group an organization is in.

Killchain reads source, configuration, CI definitions and dependency manifests. It does not inventory hardware, watch networks or inspect running hosts, so most of the 18 controls are N/A or Supporting. Be honest about that in an audit.

---

## Control Overview

| # | CIS Control | Safeguards (IG1 / IG2 / IG3 counts) | Killchain relevance |
|---|---|---|---|
| 1 | Inventory and Control of Enterprise Assets | 5 (2 / 4 / 5) | **N/A** |
| 2 | Inventory and Control of Software Assets | 7 (3 / 6 / 7) | **Partial** (software components in code; not installed-software inventory) |
| 3 | Data Protection | 14 (6 / 12 / 14) | **Partial** |
| 4 | Secure Configuration of Enterprise Assets and Software | 12 (7 / 11 / 12) | **Partial** (IaC, container, Kubernetes, application config) |
| 5 | Account Management | 6 (4 / 6 / 6) | **Supporting** |
| 6 | Access Control Management | 8 (5 / 7 / 8) | **Partial** |
| 7 | Continuous Vulnerability Management | 7 (4 / 7 / 7) | **Partial** |
| 8 | Audit Log Management | 12 (3 / 11 / 12) | **Supporting** |
| 9 | Email and Web Browser Protections | 7 (2 / 6 / 7) | **N/A** |
| 10 | Malware Defenses | 7 (3 / 7 / 7) | **Supporting** |
| 11 | Data Recovery | 5 (4 / 5 / 5) | **N/A** |
| 12 | Network Infrastructure Management | 8 (1 / 7 / 8) | **Supporting** |
| 13 | Network Monitoring and Defense | 11 (0 / 6 / 11) | **N/A** |
| 14 | Security Awareness and Skills Training | 9 (8 / 9 / 9) | **N/A** |
| 15 | Service Provider Management | 7 (1 / 4 / 7) | **Supporting** |
| 16 | Application Software Security | 14 (0 / 11 / 14) | **Full** for 16.12 only; **Partial** or **Supporting** elsewhere |
| 17 | Incident Response Management | 9 (3 / 8 / 9) | **N/A** |
| 18 | Penetration Testing | 5 (0 / 3 / 5) | **Supporting** |

---

## Control 2 — Inventory and Control of Software Assets

| Safeguard | Title | IG | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 2.1 | Establish and Maintain a Software Inventory | IG1 | Dependency scanning and lock-file checks (SA-SC-01) list the libraries a project uses; not an enterprise software inventory | **Supporting** |
| 2.2 | Ensure Authorized Software is Currently Supported | IG1 | SA-DEP-01 (update automation), `/killchain isitdeadyet` (abandoned and deprecated dependencies; needs the third-party isitdeadyet.dev Pro plan), cve-database.md | **Partial** |
| 2.6 | Allowlist Authorized Libraries | IG2 | SA-SC-02 (wildcard versions), SA-GHA-03 (unpinned actions), SA-AI-04 (MCP version pinning), supply-chain-security.md | **Supporting** |

Other Control 2 safeguards (2.3, 2.4, 2.5, 2.7): N/A.

---

## Control 3 — Data Protection

| Safeguard | Title | IG | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 3.3 | Configure Data Access Control Lists | IG1 | SA-AWS-05, SA-AWS-06 (S3), SA-GCP-03, SA-GCP-04, SA-GCP-05 (storage), SA-AZURE-02, SA-AZURE-03, SA-API-01 (object-level authorization), tenant-isolation.md | **Partial** |
| 3.10 | Encrypt Sensitive Data in Transit | IG2 | SA-GO-06 (TLS verification disabled), SA-GO-11 (TLS 1.0/1.1), SA-SH-03 (curl -k, wget no-check), SA-LLM-23, protocols-and-rpc.md, security-headers.md | **Partial** |
| 3.11 | Encrypt Sensitive Data at Rest | IG2 | SA-AWS-10 (KMS rotation), SA-FE-04 (secrets in localStorage), SA-KUBE-08, SA-LLM-23, cryptography-guide.md, api-key-encryption.md; does not confirm encryption is on for each store | **Supporting** |
| 3.12 | Segment Data Processing and Storage Based on Sensitivity | IG2 | tenant-isolation.md, SA-AI-LLM-07 (vector store and RAG access control) | **Supporting** |
| 3.14 | Log Sensitive Data Access | IG3 | SA-LLM-30, SA-SH-08 (sensitive data in logs and output) — checks for leakage into logs, not for access logging | **Supporting** |

Other Control 3 safeguards (3.1, 3.2, 3.4 through 3.9, 3.13): N/A. 3.1 data management, 3.2 data inventory and 3.7 classification are processes; killchain only detects secrets in code (see Control 5 and SA-SEC-*).

---

## Control 4 — Secure Configuration of Enterprise Assets and Software

| Safeguard | Title | IG | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 4.1 | Establish and Maintain a Secure Configuration Process | IG1 | iac-security.md, kubernetes-security.md, github-actions-security.md: references define the baseline the scanners check against; the process itself is organizational | **Supporting** |
| 4.6 | Securely Manage Enterprise Assets and Software | IG1 | SA-SH-04 (SSH host-key checking disabled), SA-GHA-08 and SA-SH-02 (unverified remote script piped to a shell), SA-IAC-04 and SA-KUBE-07 (image pinning), SA-GHA-03 | **Partial** |
| 4.7 | Manage Default Accounts on Enterprise Assets and Software | IG1 | SA-AWS-02, SA-AWS-08, SA-GCP-02 (default and key-file service accounts); default application accounts are not scanned | **Supporting** |
| 4.8 | Uninstall or Disable Unnecessary Services on Enterprise Assets and Software | IG2 | SA-SPRING-03 (actuator wildcard), SA-GRAPHQL-01 and SA-GRAPHQL-02 (introspection and debug), SA-KUBE-05, SA-KUBE-06 (host namespaces, capabilities), SA-IAC-05 and SA-IAC-06 (privileged mode, Docker socket), SA-AZURE-04 (anonymous function) | **Partial** |

Other Control 4 safeguards (4.2 network infrastructure configuration, 4.3, 4.4, 4.5, 4.9 through 4.12): N/A. 4.4 and 4.5 (host firewalls) are not scanned; cloud firewall rules are listed under Control 12.

---

## Control 5 — Account Management

| Safeguard | Title | IG | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 5.2 | Use Unique Passwords | IG1 | SA-SEC-01 through SA-SEC-04, SA-AWS-07, SA-AWS-12, SA-GCP-06, SA-AZURE-05, SA-GO-12, SA-SH-07, SA-AI-01, SA-IAC-02, SA-IAC-03, scripts/scanners/secrets.sh, SA-DEP-03 (gitleaks in CI). Finds hardcoded credentials; uniqueness across systems is not checked | **Supporting** |
| 5.5 | Establish and Maintain an Inventory of Service Accounts | IG2 | SA-GCP-02 (service account key files), SA-AWS-08; no inventory is produced | **Supporting** |

Other Control 5 safeguards: N/A.

---

## Control 6 — Access Control Management

| Safeguard | Title | IG | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 6.3 | Require MFA for Externally-Exposed Applications | IG1 | SA-AWS-02 (AssumeRole without MFA condition); MFA enforcement is an IdP setting and is mostly not scanned | **Supporting** |
| 6.5 | Require MFA for Administrative Access | IG1 | SA-AWS-02 | **Supporting** |
| 6.8 | Define and Maintain Role-Based Access Control | IG3 | SA-AWS-01, SA-AWS-03, SA-AWS-04, SA-AWS-08, SA-GCP-01, SA-AZURE-01, SA-AZURE-02 (over-broad roles), SA-API-04, SA-LLM-31, SA-LLM-38, SA-AI-LLM-03 | **Partial** |

Other Control 6 safeguards: N/A. Application-level authorization checks (SA-API-01, SA-LLM-28) are evidence for 3.3 and 6.8, not for a separate access-granting process (6.1, 6.2).

---

## Control 7 — Continuous Vulnerability Management

| Safeguard | Title | IG | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 7.1 | Establish and Maintain a Vulnerability Management Process | IG1 | SA-SP-01 and SA-SP-02 (SECURITY.md with reporting instructions), findings.json and the verdict model in finding-verification.md; a documented process is still the organization's | **Supporting** |
| 7.2 | Establish and Maintain a Remediation Process | IG1 | CVSS v4.0 scoring (cvss-scoring.md) and severity, fix guidance per finding in findings.json | **Supporting** |
| 7.4 | Perform Automated Application Patch Management | IG1 | SA-DEP-01 (Dependabot or Renovate configured), SA-DEP-02 (dependency vulnerability scan in CI), `dependency-sandbox.sh` | **Partial** |
| 7.5 | Perform Automated Vulnerability Scans of Internal Enterprise Assets | IG2 | Whole checkpoint set via `scripts/security-audit-dispatcher.sh`, dependency scanning, SARIF export for tracking. Scans code, IaC and dependencies, not hosts | **Partial** |
| 7.7 | Remediate Detected Vulnerabilities | IG2 | Findings with fixes in findings.json and SARIF 2.1.0 (`dashboard.py findings.json --sarif`); remediation is done and tracked outside killchain | **Supporting** |

Other Control 7 safeguards: 7.3 (OS patching) and 7.6 (external vulnerability scans of exposed assets) are N/A: killchain does not scan live hosts or external endpoints.

---

## Control 8 — Audit Log Management

| Safeguard | Title | IG | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 8.2 | Collect Audit Logs | IG1 | SA-AWS-11 (CloudTrail multi-region and validation), SA-GCP-10 (audit log exemptions), SA-AZURE-09 (diagnostic settings), security-logging.md | **Supporting** |
| 8.5 | Collect Detailed Audit Logs | IG2 | SA-GO-09 (unstructured logging), security-logging.md | **Supporting** |

Other Control 8 safeguards: N/A (collection and retention in running systems).

---

## Control 10 — Malware Defenses

| Safeguard | Title | IG | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 10.1 | Deploy and Maintain Anti-Malware Software | IG1 | `scripts/skill-scan.sh` and agent-skill-scan.md (vetting an agent skill or MCP server before trusting it), `dependency-sandbox.sh` (install and observe a package). This is pre-adoption vetting of code, not endpoint anti-malware | **Supporting** |

Other Control 10 safeguards: N/A.

---

## Control 12 — Network Infrastructure Management

| Safeguard | Title | IG | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 12.2 | Establish and Maintain a Secure Network Architecture | IG2 | SA-AWS-09, SA-GCP-08, SA-AZURE-06, SA-AZURE-10, SA-IAC-08, SA-IAC-09 (open ingress and host networking, in IaC) | **Supporting** |
| 12.6 | Use of Secure Network Management and Communication Protocols | IG2 | SA-GO-06, SA-GO-11, SA-SH-03, SA-SH-04, protocols-and-rpc.md | **Supporting** |

Other Control 12 safeguards: N/A.

---

## Control 15 — Service Provider Management

| Safeguard | Title | IG | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 15.1 | Establish and Maintain an Inventory of Service Providers | IG1 | Dependency list and SA-AI-LLM-05 (AI supply chain) show third-party components in code; contracts and providers are not inventoried | **Supporting** |
| 15.5 | Assess Service Providers | IG3 | agent-skill-scan.md (vetting a skill or MCP server: `/killchain skill`, `/killchain mcp`) | **Supporting** |

Other Control 15 safeguards: N/A (policy, contracts, decommissioning).

---

## Control 16 — Application Software Security

The closest fit to killchain. IG1 contains no Control 16 safeguard; all 14 start at IG2.

| Safeguard | Title | IG | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 16.1 | Establish and Maintain a Secure Application Development Process | IG2 | ci-security-pipeline.md, automated-scanning.md, SA-SAST-01, SA-SAST-02, SA-DEP-01 through SA-DEP-03 (security tooling wired into the development pipeline); the process document is the organization's | **Supporting** |
| 16.2 | Establish and Maintain a Process to Accept and Address Software Vulnerabilities | IG2 | SA-SP-01 and SA-SP-02 (SECURITY.md reporting instructions) | **Partial** |
| 16.3 | Perform Root Cause Analysis on Security Vulnerabilities | IG2 | CWE mapping per checkpoint (cwe-top25.md), trace and fix guidance in findings.json; the analysis is done by people | **Supporting** |
| 16.4 | Establish and Manage an Inventory of Third-Party Software Components | IG2 | Dependency scanning, lock files (SA-SC-01); no SBOM is produced | **Partial** |
| 16.5 | Use Up-to-Date and Trusted Third-Party Software Components | IG2 | SA-DEP-01, SA-DEP-02, SA-SC-02 (wildcard versions), SA-GHA-03, SA-IAC-04, SA-KUBE-07 (pinning), SA-AI-04, `dependency-sandbox.sh`, `/killchain isitdeadyet`, supply-chain-security.md, cve-database.md | **Full** |
| 16.6 | Establish and Maintain a Severity Rating System and Process for Application Vulnerabilities | IG2 | CVSS v4.0 vectors validated by `findings.schema.json`, severity and `hardening` classification (finding-verification.md, cvss-scoring.md) | **Full** |
| 16.7 | Use Standard Hardening Configuration Templates for Application Infrastructure | IG2 | Checks against hardened baselines: SA-IAC-01 through SA-IAC-10, SA-KUBE-01 through SA-KUBE-08, SA-SPRING-03, SA-GRAPHQL-01; iac-security.md, kubernetes-security.md. Checks configurations against a standard; does not supply templates | **Partial** |
| 16.8 | Separate Production and Non-Production Systems | IG2 | SA-JS-10 (debugger statement shipped), SA-GRAPHQL-02 and SA-SPRING-03 (debug and actuator settings left on); environment separation is organizational | **Supporting** |
| 16.9 | Train Developers in Application Security Concepts and Secure Coding | IG2 | Per-checkpoint remediation text and the language and framework references serve as developer guidance; not a training program | **Supporting** |
| 16.10 | Apply Secure Design Principles in Application Architectures | IG2 | tenant-isolation.md, resource-exhaustion.md, protocols-and-rpc.md, memory-safety-and-ipc.md, SA-AI-LLM-03, SA-API-01 through SA-API-04 | **Partial** |
| 16.11 | Leverage Vetted Modules or Services for Application Security Components | IG2 | SA-PY-09 and SA-PY-10 (hand-rolled or weak hashing), SA-JS-05 and SA-GO-07 (non-crypto RNG), SA-LLM-23, SA-LLM-39, cryptography-guide.md | **Supporting** |
| 16.12 | Implement Code-Level Security Checks | IG3 | The whole checkpoint set (static analysis across 15 languages and the framework checkpoints), the hunter/verifier model with a refutation checklist (finding-verification.md), SA-SAST-01 and SA-SAST-02 (SAST in CI), SARIF export. Static only; dynamic analysis is not performed | **Full** |
| 16.13 | Conduct Application Penetration Testing | IG3 | N/A — killchain is not a penetration test, though its attack-chain output can scope one | **N/A** |
| 16.14 | Conduct Threat Modeling | IG3 | Attack chains linking findings (finding-verification.md) and design-level references are inputs to threat modeling; not a threat model | **Supporting** |

---

## Control 18 — Penetration Testing

| Safeguard | Title | IG | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 18.3 | Remediate Penetration Test Findings | IG2 | Verifier-confirmed findings and fix guidance can be fed into the same remediation flow; killchain does not run penetration tests | **Supporting** |

Other Control 18 safeguards: N/A.

---

## Controls With No Safeguard-Level Mapping

- **Control 1** Inventory and Control of Enterprise Assets: N/A.
- **Control 9** Email and Web Browser Protections: N/A. (Response header and CORS checks, such as SA-LLM-24 and SA-FE-05, concern the organization's own web apps, not browser or email client controls.)
- **Control 11** Data Recovery: N/A.
- **Control 13** Network Monitoring and Defense: N/A.
- **Control 14** Security Awareness and Skills Training: N/A (16.9 is the only developer-training link, listed above).
- **Control 17** Incident Response Management: N/A. supply-chain-incident-response.md is a playbook, not evidence of an incident response capability.

---

## Coverage Summary

Counts are of safeguards listed in the tables above (not all 153).

| Coverage Level | Safeguards |
|---|---|
| Full | 3 (16.5, 16.6, 16.12) |
| Partial | 12 |
| Supporting | 28 |
| N/A (listed) | 1 (16.13) |
| **Total listed** | **44** |

| Implementation Group | Where evidence helps |
|---|---|
| IG1 | 2.1, 2.2, 3.3, 4.1, 4.6, 4.7, 5.2, 6.3, 6.5, 7.1, 7.2, 7.4, 8.2, 10.1, 15.1 — mostly Supporting or Partial |
| IG2 | 2.6, 3.10 to 3.12, 4.8, 7.5, 7.7, 8.5, 12.2, 12.6, 16.1 to 16.11, 18.3 |
| IG3 | 3.14, 6.8, 15.5, 16.12 to 16.14 |

An IG1 organization gets limited value: Control 16 starts at IG2 and killchain's IG1 evidence is mostly secrets, dependency updates and configuration hardening.

---

## Gap Analysis

1. **No asset inventories.** Controls 1, 2.4 and 5.1 need discovery tooling; killchain only lists libraries and findings.
2. **No SBOM.** 2.1 and 16.4 get dependency-scan and lock-file evidence only.
3. **No live scanning.** 7.3, 7.6 and Controls 8, 13 need running systems.
4. **No dynamic testing.** 16.12 is met for static analysis only; 16.13 and Control 18 are out of scope.
5. **Organizational controls** (policies, training, incident response, contracts) are outside scope.
6. **IG membership** here follows the CIS guide PDF; recheck it against the current download at https://www.cisecurity.org/controls/v8-1 before relying on it.

---

## How to Use This in an Audit

1. Run `/killchain` and keep `findings.json`; produce `findings.sarif` with `dashboard.py findings.json --sarif` if the evidence must go into a SARIF-aware platform.
2. For each safeguard in the organization's Implementation Group, take the checkpoint IDs in its row and list the confirmed findings and clean results for them. A checkpoint with no hits is evidence only for the files and languages it covers.
3. Pair every **Partial** and **Supporting** row with the procedural or runtime evidence its row names.
4. Do not claim a safeguard as met on the strength of this mapping. It shows which checkpoints give evidence; the assessor decides sufficiency.
5. Record scan date and killchain version with the evidence.

---

## Cross-References

| Related Standard | Mapping Document |
|---|---|
| NIST SP 800-53 Rev. 5 | compliance-nist-800-53.md |
| NIST CSF 2.0 | compliance-nist-csf.md |
| ISO/IEC 27001:2022 | compliance-iso27001.md |
| SOC 2 | compliance-soc2.md |
| PCI DSS | compliance-pci-dss.md |
| CVSS v4.0 | cvss-scoring.md |

---

## Changelog

| Date | Change | Author |
|---|---|---|
| 2026-12-09 | Initial CIS Controls v8.1 mapping: all 18 controls, safeguard rows where killchain gives evidence | killchain |
