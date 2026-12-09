# HIPAA Security Rule Compliance Mapping

Maps HIPAA Security Rule (45 CFR Part 164, Subpart C) requirements to killchain checkpoints. Use this reference when auditing applications that create, receive, maintain, or transmit electronic protected health information (ePHI). Checkpoints prefixed with LIVE-* are runtime/dynamic checks; all others are static analysis checkpoints defined in checkpoints.yaml.

**Regulation:** HIPAA Security Rule (45 CFR 164.302-164.318)
**Scope:** Technical safeguards, administrative safeguards (security-relevant), and organizational requirements mapped to 592 security checkpoints

---

## Technical Safeguards (Section 164.312)

### 164.312(a)(1) -- Access Control (Required)

Implement technical policies and procedures for electronic information systems that maintain ePHI to allow access only to authorized persons or software programs.

| HIPAA Spec | Type | Description | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 164.312(a)(2)(i) | Required | Unique User Identification | SA-AWS-03 (wildcard principals), SA-GCP-03 (allUsers/allAuthenticatedUsers), SA-AZURE-02 (role scope) | **Partial** -- cloud IAM checks |
| 164.312(a)(2)(ii) | Required | Emergency Access Procedure | None | **None** -- procedural control |
| 164.312(a)(2)(iii) | Addressable | Automatic Logoff | SA-EXPRESS-04 (session cookie configuration) | **Low** -- session cookie settings only; no timeout or logoff check |
| 164.312(a)(2)(iv) | Addressable | Encryption and Decryption | SA-AWS-05/SA-AWS-06 (S3 public access), SA-AZURE-03 (Blob access), SA-GCP-04/SA-GCP-05 (GCS access), SA-AWS-10 (KMS rotation), SA-23/SA-24 (weak hashing), SA-PY-09, SA-JAVA-08, SA-JAVA-10, and similar per language (SA-CS-06, SA-NODE-12, SA-RB-12) | **Good** -- storage exposure, key rotation and weak crypto detection |

**Framework-Specific Authentication Checkpoints:**

| Framework | Checkpoint | What It Checks |
|---|---|---|
| Spring | SA-SPRING-01 | permitAll scope in the security filter chain |
| ASP.NET | SA-DOTNET-01 | Authentication middleware ordering |
| Django | SA-20 | No framework-specific checkpoint; authentication covered by the LLM review |
| Rails | SA-20 | No framework-specific checkpoint; authentication covered by the LLM review |
| Express | SA-EXPRESS-05 | Rate limiting on auth endpoints |
| NestJS | SA-NEST-01 | AuthGuard ordering before RolesGuard |
| Flask | SA-20 | No framework-specific checkpoint; authentication covered by the LLM review |
| FastAPI | SA-FASTAPI-01, SA-FASTAPI-06 | Missing Depends() authentication, OAuth2/JWT implementation issues |
| Gin | SA-GIN-01 | Auth middleware ordering |
| Blazor | SA-BLAZOR-01 | Server-side [Authorize] enforcement |

**IAM/Authorization Checkpoints:**

| Provider | Checkpoints | What They Check |
|---|---|---|
| AWS | SA-AWS-01, SA-AWS-02, SA-AWS-03, SA-AWS-04, SA-AWS-08 | Wildcard actions, AssumeRole conditions, wildcard principals, PassRole scope, admin policy attachment |
| GCP | SA-GCP-01, SA-GCP-03 | Primitive roles, public access (allUsers/allAuthenticatedUsers) |
| Azure | SA-AZURE-01, SA-AZURE-02 | Contributor scope, role assignments |

#### Gaps
- No break-glass/emergency access procedure validation
- No session timeout enforcement verification at runtime
- No user provisioning/deprovisioning workflow checks

---

### 164.312(b) -- Audit Controls (Required)

Implement hardware, software, and/or procedural mechanisms that record and examine activity in systems that contain or use ePHI.

| HIPAA Spec | Type | Description | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 164.312(b) | Required | Audit controls implemented | SA-AWS-11 (CloudTrail config), SA-GCP-10 (audit log exemptions), SA-AZURE-09 (diagnostic logging) | **Good** -- cloud audit log configuration |

**Cloud Audit Logging Checkpoints:**

| Provider | Checkpoint | What It Checks |
|---|---|---|
| AWS | SA-AWS-11 | CloudTrail multi-region trails, log file validation enabled |
| GCP | SA-GCP-10 | Audit log exemptions |
| Azure | SA-AZURE-09 | Diagnostic settings present |

**Application Logging Checkpoints:**

| Framework | Checkpoint | What It Checks |
|---|---|---|
| Go | SA-GO-09 | Unstructured logging (use log/slog for security events) |
| PHP | SA-48 | Log injection from unsanitized user input |
| Elixir | SA-EX-04 | Secrets passed to Logger or inspect |
| Android | SA-ANDROID-10 | Sensitive data in log output |
| iOS | SA-IOS-10 | Sensitive data in NSLog |

#### Gaps
- No ePHI access logging verification (who accessed what patient data)
- No log retention period enforcement
- No log integrity protection beyond CloudTrail validation
- No centralized logging/SIEM configuration checks
- No audit log review process validation

---

### 164.312(c)(1) -- Integrity (Required)

Implement policies and procedures to protect ePHI from improper alteration or destruction.

| HIPAA Spec | Type | Description | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 164.312(c)(1) | Required | ePHI integrity | Input validation checkpoints (below), deserialization prevention (SA-21, SA-22), supply chain integrity (SA-SC-01, SA-SC-02) | **Good** -- comprehensive input validation |
| 164.312(c)(2) | Addressable | Mechanism to authenticate ePHI | SA-AWS-11 (log file validation), SA-SC-01/SA-SC-02 (dependency integrity) | **Partial** -- limited to log and dependency integrity |

**Input Validation / Injection Prevention (Data Integrity):**

| Attack Vector | Checkpoints | Languages/Frameworks |
|---|---|---|
| SQL Injection | SA-17 (prepared statements review), SA-PY-07, SA-PY-08, SA-JAVA-05, SA-CS-03, SA-GO-03, SA-RS-06, SA-RB-07, SA-DJANGO-01 | Most backend languages; JavaScript/Node has no SQL checkpoint |
| XSS | SA-13 (PHP echo), SA-JS-02, SA-JS-03, SA-REACT-01, SA-VUE-01, SA-ANG-01, SA-FE-01 | PHP, JS, all frontend frameworks |
| Command Injection | SA-25 through SA-28 (PHP), SA-PY-04, SA-PY-05, SA-JAVA-07, SA-CS-05, SA-GO-04, SA-RB-03, SA-NODE-01 | All backend languages |
| Deserialization | SA-21, SA-22 (PHP), SA-PY-01, SA-PY-06, SA-JAVA-01, SA-CS-01, SA-RB-04, SA-RB-05 | All backend languages |
| XXE | SA-08, SA-08b, SA-09 (PHP), SA-JAVA-06, SA-CS-04, SA-PY-13 | PHP, Java, C#, Python |
| Path Traversal | SA-53, SA-54 (PHP), SA-NODE-02, SA-JAVA-12, SA-GO-05, SA-RS-08, SA-RAILS-05 | All backend languages |
| SSRF | SA-JAVA-11, SA-GO-08, SA-NODE-15, SA-RB-10, SA-LARAVEL-07 | All backend languages |
| Code Injection | SA-37, SA-38, SA-39 (PHP eval/assert/preg_replace) | PHP-specific |

#### Gaps
- No database integrity constraint validation
- No data-at-rest integrity verification (checksums, HMAC)
- No ePHI modification tracking

---

### 164.312(d) -- Person or Entity Authentication (Required)

Implement procedures to verify that a person or entity seeking access to ePHI is the one claimed.

| HIPAA Spec | Type | Description | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 164.312(d) | Required | Person/entity authentication | All auth checkpoints (SA-SPRING-01, SA-DOTNET-01, SA-FASTAPI-06, SA-NEST-01, etc.), SA-23/SA-24 (password hashing), SA-AWS-02 (MFA conditions) | **Good** -- authentication implementation checks |

**Authentication Strength Checkpoints:**

| Category | Checkpoints | What They Check |
|---|---|---|
| Weak Password Hashing | SA-23 (md5), SA-24 (sha1), SA-PY-09, SA-JAVA-08, SA-CS-06, SA-RB-12, SA-NODE-12, SA-IOS-08, SA-LARAVEL-06 | Insecure hash algorithms for passwords |
| Insecure Randomness | SA-29, SA-30 (PHP rand/mt_rand), SA-JS-05, SA-NODE-08, SA-JAVA-09 | Weak token/session generation |
| Hardcoded Credentials | SA-04, SA-05, SA-06 (PHP), SA-AWS-07 (Lambda), SA-AWS-12 (IaC), SA-SEC-01 through SA-SEC-03 | Secrets in source code |
| MFA Conditions | SA-AWS-02 (AssumeRole without MFA condition) | Cloud IAM MFA enforcement |

#### Gaps
- No MFA implementation validation across identity providers
- No biometric authentication checks
- No certificate-based authentication validation
- No multi-factor authentication strength assessment

---

### 164.312(e)(1) -- Transmission Security (Required)

Implement technical security measures to guard against unauthorized access to ePHI being transmitted over an electronic communications network.

| HIPAA Spec | Type | Description | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 164.312(e)(2)(i) | Addressable | Integrity controls for transmission | LIVE-TLS-VERSION (TLS version), LIVE-TLS-NOSSL (no HTTPS) | **Partial** -- runtime TLS version and HTTPS checks; no cipher-suite check |
| 164.312(e)(2)(ii) | Addressable | Encryption for transmission | LIVE-TLS-VERSION, LIVE-TLS-NOSSL, LIVE-HDR-HSTS, SA-IOS-02 (ATS bypass), SA-ANDROID-05 (cleartext traffic) | **Good** -- TLS version, HTTPS and HSTS validation; no certificate-validity check |

**Security Header Checkpoints (Transmission Protection):**

| Header | Checkpoint | Purpose |
|---|---|---|
| HSTS | LIVE-HDR-HSTS | Force HTTPS connections |
| CSP | LIVE-HDR-CSP, SA-LLM-24 | Prevent unauthorized script execution |
| X-Content-Type-Options | LIVE-HDR-XCONTENTTYPEOPTIONS | Prevent MIME sniffing |
| X-Frame-Options | LIVE-HDR-XFRAMEOPTIONS | Prevent clickjacking |
| Referrer-Policy | LIVE-HDR-REFERRERPOLICY | Control referrer information leakage |

**Framework TLS/Security Configuration:**

| Framework | Checkpoint | What It Checks |
|---|---|---|
| Express | SA-EXPRESS-01 | Helmet middleware ordering (security headers) |
| Go | SA-GO-06, SA-GO-11 | TLS verification disabled, TLS 1.0/1.1 |
| Kotlin | SA-KT-04, SA-KT-05 | Trust-all TrustManager, always-true HostnameVerifier |
| Swift | SA-SWIFT-05, SA-SWIFT-06 | ATS disabled, blanket server-trust acceptance |
| Dart/Flutter | SA-DART-02, SA-FLUTTER-03 | badCertificateCallback accepting any certificate |
| Shell | SA-SH-03 | curl -k / wget --no-check-certificate |
| Runtime (any stack) | LIVE-TLS-NOSSL, LIVE-TLS-VERSION | No HTTPS, outdated TLS version |
| iOS | SA-IOS-02 | App Transport Security (ATS) bypass detection |
| Android | SA-ANDROID-05 | Cleartext traffic allowed (usesCleartextTraffic) |

**Cookie Security (Session Transmission):**

| Framework | Checkpoint | What It Checks |
|---|---|---|
| PHP | SA-33 | Direct $_COOKIE access |
| Express | SA-EXPRESS-04 | Session cookie secret, httpOnly and secure flags |
| Ktor | SA-KTOR-08 | Session cookie with secure=false or httpOnly=false |
| Actix / Axum | SA-ACTIX-06, SA-AXUM-06 | Cookie built with .secure(false) |
| Play / Vapor | SA-PLAY-05, SA-VAPOR-06 | Session cookie without Secure / HttpOnly |
| Runtime (any stack) | LIVE-COOKIE-SECURE, LIVE-COOKIE-HTTPONLY, LIVE-COOKIE-SAMESITE | Cookie flags on live responses |

#### Gaps
- No VPN/IPSec configuration checks
- No email encryption (S/MIME, PGP) validation
- No HL7/FHIR transport security checks (healthcare-specific)
- No API gateway TLS termination validation

---

## Administrative Safeguards (Section 164.308) -- Security-Relevant Technical Controls

### 164.308(a)(1) -- Security Management Process (Required)

Implement policies and procedures to prevent, detect, contain, and correct security violations.

| HIPAA Spec | Type | Description | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 164.308(a)(1)(ii)(A) | Required | Risk Analysis | All 592 checkpoints collectively; CVSS scoring (cvss-scoring.md); CWE Top 25 (cwe-top25.md); OWASP Top 10 (owasp-top10.md) | **Good** -- automated risk identification |
| 164.308(a)(1)(ii)(B) | Required | Risk Management | SA-DEP-01 through SA-DEP-03 (vulnerability management), SA-14/SA-15 (Dependabot), SA-SC-01/SA-SC-02 (supply chain) | **Partial** -- identification only, not remediation tracking |
| 164.308(a)(1)(ii)(C) | Required | Sanction Policy | None | **None** -- organizational control |
| 164.308(a)(1)(ii)(D) | Required | Information System Activity Review | SA-AWS-11, SA-GCP-10, SA-AZURE-09 (audit logs) | **Partial** -- log configuration, not review process |

**Vulnerability Scanning Checkpoints:**

| Category | Checkpoints | What They Check |
|---|---|---|
| Dependency CVEs | SA-DEP-01 (Dependabot/Renovate), SA-DEP-02 (CI vulnerability scan), SA-07 (composer audit) | Known vulnerabilities in dependencies |
| SAST | SA-SAST-02 (semgrep), SA-SAST-01 (PHPStan) | Static code analysis |
| Secret Scanning | SA-SEC-01 through SA-SEC-03 (key patterns), SA-02/SA-03 (env files) | Leaked credentials |
| Supply Chain | SA-SC-01, SA-SC-02 | Dependency integrity and provenance |
| Deep Scanning | SA-16 through SA-20 | Multi-pass analysis with LLM augmentation |
| CI Integration | SA-07 (composer audit), SA-SAST-02 (semgrep in CI) | Per-commit scanning |

### 164.308(a)(3) -- Workforce Security (Required)

| HIPAA Spec | Type | Description | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 164.308(a)(3)(ii)(A) | Addressable | Authorization/Supervision | SA-AWS-01 through SA-AWS-04 (IAM), SA-GCP-01/SA-GCP-02, SA-AZURE-01/SA-AZURE-02 | **Partial** -- cloud permission checks |
| 164.308(a)(3)(ii)(B) | Addressable | Workforce Clearance | None | **None** -- HR process |
| 164.308(a)(3)(ii)(C) | Addressable | Termination Procedures | None | **None** -- HR process |

### 164.308(a)(4) -- Information Access Management (Required)

| HIPAA Spec | Type | Description | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 164.308(a)(4)(ii)(A) | Addressable | Isolating Healthcare Clearinghouse Functions | None | **None** -- network segmentation |
| 164.308(a)(4)(ii)(B) | Required | Access Authorization | SA-AWS-01 (least privilege), SA-GCP-01, SA-AZURE-01, SA-40 (IDOR) | **Partial** |
| 164.308(a)(4)(ii)(C) | Addressable | Access Establishment and Modification | None | **None** -- process control |

### 164.308(a)(5) -- Security Awareness and Training (Required)

| HIPAA Spec | Type | Description | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 164.308(a)(5)(ii)(A) | Addressable | Security Reminders | SA-AI-01 through SA-AI-04 (AI security), SA-LLM-21 through SA-LLM-43 (code review guidance) | **Partial** -- in-context security guidance |
| 164.308(a)(5)(ii)(B) | Addressable | Protection from Malicious Software | SA-DEP-01 through SA-DEP-03 (dependency scanning), SA-SAST-01/SA-SAST-02 | **Partial** -- code-level only |
| 164.308(a)(5)(ii)(C) | Addressable | Log-in Monitoring | SA-EXPRESS-05 (rate limiting on auth endpoints), SA-LLM-29 | **Low** |
| 164.308(a)(5)(ii)(D) | Addressable | Password Management | SA-23/SA-24 (hashing), SA-LARAVEL-06 | **Low** |

### 164.308(a)(6) -- Security Incident Procedures (Required)

| HIPAA Spec | Type | Description | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 164.308(a)(6)(ii) | Required | Response and Reporting | SA-01 (SECURITY.md), supply-chain-incident-response.md reference | **Low** -- file presence and reference material only |

### 164.308(a)(7) -- Contingency Plan (Required)

| HIPAA Spec | Type | Description | Related Checkpoints | Coverage |
|---|---|---|---|---|
| 164.308(a)(7)(ii)(A-E) | Mixed | Data backup, disaster recovery, emergency mode | None directly | **None** -- infrastructure operations control |

---

## Coverage Summary

| HIPAA Section | Coverage Level | Checkpoint Count | Key Gaps |
|---|---|---|---|
| 164.312(a) Access Control | Good | ~40 | Emergency access, session timeout runtime verification |
| 164.312(b) Audit Controls | Good | ~15 | Log retention, SIEM, ePHI access tracking |
| 164.312(c) Integrity | Good | ~60 | Database constraints, data-at-rest integrity |
| 164.312(d) Authentication | Good | ~30 | MFA validation, biometrics |
| 164.312(e) Transmission | Good | ~25 | VPN, HL7/FHIR transport, email encryption |
| 164.308(a)(1) Security Mgmt | Good | ~30 | Remediation tracking, sanction policy |
| 164.308(a)(3) Workforce | Low | ~8 | HR processes out of scope |
| 164.308(a)(4) Access Mgmt | Partial | ~8 | Access provisioning workflows |
| 164.308(a)(5) Awareness | Partial | ~25 | Training records, formal programs |
| 164.308(a)(6) Incidents | Low | ~2 | Incident response plan depth |
| 164.308(a)(7) Contingency | None | 0 | Backup/DR out of scope |

**Overall HIPAA Security Rule coverage: ~55% of technical safeguards, ~25% of administrative safeguards.**

The killchain provides strong coverage of the Technical Safeguards (164.312), particularly for access control, integrity, and transmission security. Administrative safeguards that require organizational processes (workforce security, contingency planning, incident response) are largely out of scope.

### Healthcare-Specific Gaps

The following healthcare-specific security concerns are not covered by current checkpoints:

1. **HL7/FHIR API security** -- No checks for healthcare interoperability protocol security
2. **PHI in logs** -- No detection of patient identifiers in application logs
3. **De-identification validation** -- No HIPAA Safe Harbor or Expert Determination method checks
4. **Business Associate Agreement (BAA) enforcement** -- No cloud provider BAA status verification
5. **Minimum Necessary Standard** -- No data minimization validation in API responses

### Recommended Supplementary Controls

For full HIPAA Security Rule compliance, supplement killchain with:

1. **Identity governance platform** (Okta, Azure AD) for 164.312(a) and 164.308(a)(3-4)
2. **SIEM/log management** (Splunk, Datadog) for 164.312(b)
3. **Backup and DR solution** for 164.308(a)(7)
4. **GRC platform** (Drata, Vanta) for administrative safeguards
5. **Healthcare-specific security tools** (Protenus, ClearDATA) for ePHI monitoring

---

## Changelog

| Date | Version | Changes |
|---|---|---|
| 2026-03-31 | 1.0.0 | Initial HIPAA Security Rule compliance mapping for 592 checkpoints |
