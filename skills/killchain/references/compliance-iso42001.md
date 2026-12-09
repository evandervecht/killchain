# ISO/IEC 42001:2023 AI Management System -- Annex A Checkpoint Mapping

Maps the Annex A controls of ISO/IEC 42001:2023 (AI management system, AIMS) that a code and configuration scanner can evidence to killchain checkpoints. Use it when an organisation building or operating AI systems pursues or maintains an AIMS certification and needs technical evidence. Checkpoints prefixed with LIVE-* are runtime checks; all others are defined in checkpoints.yaml.

**Standard:** ISO/IEC 42001:2023, first edition, December 2023 (status and date not re-verified here, see below)
**Annex A structure:** 38 controls in nine areas, A.2 to A.10 (count confirmed by a secondary source; area titles below are short topic names, exact wording not verified)
**Basis of this mapping:** public control numbers and short public titles only. The standard is paywalled and is not quoted. Verify exact wording against a licensed copy.

**Sources checked:** https://www.iso.org/standard/81230.html (could not be fetched, HTTP 403; edition and date not confirmed from the page), secondary search results for the Annex A structure. Nothing here is verified against the iso.org page itself.

**Legend:**
- **Full** -- Checkpoints provide automated evidence sufficient for the control.
- **Partial** -- Checkpoints cover part of the control; manual/procedural evidence also required.
- **Supporting** -- Checkpoints provide supplementary evidence but do not directly implement the control.
- **N/A** -- Control has no meaningful mapping to code or runtime scanning.

ISO 42001 is a management-system standard. Most of it (policy, roles, impact assessment, stakeholder communication) is organisational and out of scope for a scanner. The mapping covers the three areas a scanner can evidence: AI system life cycle (A.6), data for AI systems (A.7) and third-party relationships (A.10), plus a few supporting rows.

---

## A.6 -- AI system life cycle

| Control area | Related checkpoints and features | Coverage |
|---|---|---|
| A.6.1 Objectives and processes for responsible development | N/A -- organisational. SA-SAST-01, SA-SAST-02 (static analysis in CI) show a security gate exists in the pipeline | **Supporting** |
| A.6.2 Design and development (requirements, verification and validation) | SA-AI-LLM-01 (prompt injection), SA-AI-LLM-04 (output validated before execution), SA-AI-LLM-03 (least-privilege tools), SA-AI-LLM-08 (grounding, overreliance), SA-AI-02 (safety mechanisms not disabled), llm-security.md | **Partial** |
| A.6.2 Deployment | SA-AI-04 (MCP versions pinned), SA-GHA-01 to SA-GHA-08 (CI/CD hardening), SA-IAC-04 and SA-KUBE-07 (pinned images), SA-DEP-01 to SA-DEP-03 | **Partial** |
| A.6.2 Operation and monitoring | SA-AI-LLM-09 (rate limits, cost caps, loop bounds, timeouts), SA-LLM-29 (resource limits), SA-API-03 (rate limiting), resource-exhaustion.md | **Partial** |
| A.6.2 Event logs | SA-AI-LLM-02 (no sensitive data leaked via agent config and logs), SA-48 (log injection), SA-AWS-11, SA-GCP-10, SA-AZURE-09 (cloud audit logging), security-logging.md | **Partial** |
| A.6.2 Technical documentation | N/A -- no model card or system card validation | **N/A** |

## A.7 -- Data for AI systems

| Control area | Related checkpoints and features | Coverage |
|---|---|---|
| A.7.2 Data for development and enhancement | SA-AI-LLM-06 (training, fine-tune and RAG ingestion data validated and provenance-checked) | **Partial** |
| A.7.3 Acquisition of data | SA-AI-LLM-06 (provenance checks), SA-AI-LLM-05 (AI supply chain) | **Supporting** |
| A.7.4 Quality of data | N/A -- no data quality metrics | **N/A** |
| A.7.5 Data provenance | SA-AI-LLM-06 (provenance), SA-AI-LLM-05 | **Supporting** |
| A.7.6 Data preparation | N/A | **N/A** |
| Protection of data used by AI systems | SA-AI-LLM-07 (vector store access control, tenant and document permissions), tenant-isolation.md, SA-AI-01 and SA-SEC-01 to SA-SEC-04 (secrets), SA-AWS-05, SA-AWS-06, SA-GCP-04, SA-AZURE-03 (public storage) | **Partial** |

## A.8 and A.9 -- Information for interested parties, use of AI systems

| Control area | Related checkpoints and features | Coverage |
|---|---|---|
| A.8 Information for interested parties | N/A -- user documentation and incident communication. findings.json and SARIF export can feed vulnerability reports | **Supporting** |
| A.9 Use of AI systems (intended use, human oversight) | SA-AI-LLM-03 (permission audit), SA-AI-03 (no unrestricted Bash in skills), SA-AI-02 (safety hooks not disabled), SA-AI-LLM-08 (human review of high-stakes actions) | **Partial** |

## A.10 -- Third-party and customer relationships

| Control area | Related checkpoints and features | Coverage |
|---|---|---|
| A.10.2 Allocating responsibilities | N/A -- contractual | **N/A** |
| A.10.3 Suppliers | Dependency scanning (SA-DEP-01, SA-DEP-02, SA-DEP-03, SA-SC-01), the killchain-vet skill (`/killchain-vet skill`, `/killchain-vet mcp` vetting of third-party skills and MCP servers), SA-AI-LLM-05, SA-AI-04, SA-GHA-03 (actions pinned to commit SHA), supply-chain-security.md, supply-chain-incident-response.md | **Partial** |
| A.10.4 Customers | N/A -- customer expectations; tenant-isolation.md and SA-AI-LLM-07 evidence isolation between customers | **Supporting** |

## A.2 to A.5 -- Policies, organisation, resources, impact assessment

| Control area | Related checkpoints and features | Coverage |
|---|---|---|
| A.2 Policies related to AI | N/A | **N/A** |
| A.3 Internal organization | N/A | **N/A** |
| A.4 Resources for AI systems | SA-SP-01, SA-SP-02 (SECURITY.md exists with reporting process) only as weak evidence of resource documentation | **N/A** |
| A.5 Assessing impacts of AI systems | N/A -- impact assessment is a human process | **N/A** |

---

## Gaps

- No model card, system card or technical documentation validation.
- No data quality, representativeness or bias checks (A.7.4, A.7.6).
- No impact assessment or risk register (A.5, and the clause 6 risk process of the standard).
- No AI policy, roles or competence evidence (A.2, A.3, A.4).
- Model-level attacks (extraction, inference, adversarial examples) need ML tooling; killchain only covers code and configuration around the model.

## Using this in an audit

1. Scope the AI systems and their pipelines (training, RAG ingestion, agents, MCP servers).
2. Run `/killchain` on the repository; add `/killchain-vet skill` or `/killchain-vet mcp` for each third-party skill or server in use.
3. Record the results in `findings.json` (schema: findings.schema.json), score with CVSS v4.0 (cvss-scoring.md), export SARIF if the AIMS tooling takes it.
4. Attach the checkpoint results to the A.6, A.7 and A.10 evidence rows above. Treat anything marked Partial as incomplete without documented procedures.

## Cross-References

| Related document | File |
|---|---|
| EU AI Act (Articles 9, 13, 14, 15) | compliance-eu-ai-act.md |
| OWASP LLM Top 10 2025 and agent auditing | llm-security.md |
| Vetting skills and MCP servers | the killchain-vet skill |
| ISO 27001 (security controls under the AIMS) | compliance-iso27001.md |
| Resource exhaustion, tenant isolation | resource-exhaustion.md, tenant-isolation.md |

## Changelog

| Date | Version | Changes |
|---|---|---|
| 2026-12-09 | 1.0.0 | Initial ISO/IEC 42001:2023 Annex A mapping |
