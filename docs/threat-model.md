# Threat Model (Platform STRIDE & MCP Server)

## 1. Protected Assets & Trust Boundaries

- **Protected Assets**:
  - Target FastAPI application and PostgreSQL workload data.
  - Terraform state, AWS LocalStack IAM roles, KMS keys, and S3 audit reports bucket.
  - Container supply chain (OCI registry images, Cosign signing keys, SBOMs).
  - Compliance reports and MCP server authentication/audit logs.
- **Threat Actors**:
  - External attacker targeting exposed services or CI/CD artifacts.
  - Compromised contributor / accidental developer pushing secrets or insecure IaC.
  - Malicious container image / dependency supply-chain attacker.
  - Untrusted scan data containing indirect prompt injections aimed at the MCP AI assistant.

## 2. Platform STRIDE Analysis

| Category | Threat Scenario | Target Component | Mitigation Implemented | Reference |
| :--- | :--- | :--- | :--- | :--- |
| **Spoofing** | Deploying an untrusted or tampered container image pretending to be `target-api` | Kubernetes cluster | Cosign image signing + Kyverno `verify-signed-images` admission enforcement | CIS K8s 4.2.6, ISO 27001 A.5.21 |
| **Tampering** | Out-of-band modification of Security Groups or NetworkPolicies (config drift) | AWS VPC / Kubernetes | Terraform IaC state reconciliation (`terraform plan` drift detection & `apply`) | ISO 27001 A.8.9 |
| **Repudiation** | Unattributed changes to infra or untracked AI compliance actions | CI/CD & MCP Server | Git signed history, VPC Flow Logs, S3 access logs, MCP JSONL audit log | ISO 27001 A.8.15 |
| **Information Disclosure** | Hardcoded AWS keys or DB passwords committed to Git; unencrypted S3/EBS | Git repo, S3, EC2 | Gitleaks pre-merge gate, `random_password` in K8s Secrets, KMS encryption + S3 Public Access Block | CIS AWS 2.1.5, OWASP A02 |
| **Denial of Service** | Unbounded pod CPU/memory exhaustion or API outage | Kubernetes `devsecops-app` | Container CPU/memory limits + Prometheus alerts (`TargetAPIDown`, `HighHTTP5xxErrorRate`) | ISO 27001 A.8.16 |
| **Elevation of Privilege** | Privileged container breakout or SSH `0.0.0.0/0` + IMDSv1 credential theft | Pods / EC2 / IAM | Kyverno non-root + `drop ALL` caps, `readOnlyRootFilesystem`, Checkov blocking open SSH, IMDSv2 enforced | CIS AWS 5.2/5.6, CIS K8s 5.2.1 |

## 3. MCP Server Threat Model

Because Project 2 exposes compliance findings and remediation proposals via an MCP server (`mcp_server/server.py`), the MCP boundary introduces dedicated AI-tooling risks:

| Threat | Risk Description | Control Implemented |
| :--- | :--- | :--- |
| **Over-Privileged Tool Execution** | Assistant autonomously modifies Terraform/Git or merges insecure fixes | Read-only default (`scope="read"`). `propose_remediation_pr` requires elevated `propose_pr` scope AND a two-step human `approval_code` challenge; never auto-merges. |
| **Indirect Prompt Injection** | Malicious instructions hidden inside Prowler/kube-bench descriptions or AWS resource tags trick the LLM into approving a PR | `sanitize_untrusted_text()` strips injection patterns and flags `injection_suspected`; outputs are wrapped in `<untrusted_scan_data>` warnings. |
| **Tool Poisoning / Tampering** | Hidden directives in MCP tool docstrings manipulate model behavior | Tool docstrings are static, version-controlled in Git, code-reviewed, and tested by `mcp_server/tests/test_mcp_server.py`. |
| **Token Replay & Broad Access** | Long-lived static API keys leaked from assistant context | Short-lived HMAC-SHA256 tokens (`ttl_seconds <= 900`, default 300s) with explicit `scope` verification (`read` vs `propose_pr`). |
| **Data Leakage & Untracked Queries** | Sensitive credentials sent to LLM or unlogged queries | Scan outputs contain only control IDs/metadata (zero secrets); every call is recorded in `artifacts/mcp_audit.jsonl`. |
