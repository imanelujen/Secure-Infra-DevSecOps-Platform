# Secure Infra & DevSecOps Platform (Project 2)

An end-to-end DevSecOps platform designed around four integrated blocks: **Infrastructure Engineering (IaC)**, **CI/CD & DevSecOps**, **Infrastructure Security & Hardening**, and **Operations, Monitoring & Compliance (GRC + MCP)**. The platform emphasizes prevention before deployment, cryptographic supply-chain integrity, automated compliance auditing (CIS & ISO 27001), and an AI compliance assistant backed by a security-hardened MCP server.

---

## Architecture Overview

```mermaid
flowchart LR
  Dev["Git Push / PR"] --> CI["DevSecOps Pipeline\nGitleaks | Semgrep | Checkov | Pytest | Trivy"]
  CI --> Supply["Supply Chain\nDocker Build -> Syft SBOM -> Cosign Sign"]
  Supply --> Reg["Local Registry (:5001)"]
  CI --> TF["Terraform IaC"]
  TF --> LS["LocalStack AWS\nVPC, Flow Logs, KMS, S3, IAM, EC2"]
  TF --> Kind["kind Kubernetes Cluster"]
  Reg --> Kyv["Kyverno Admission Control\nCosign Verify + Pod Hardening"]
  Kyv --> App["Target App\nFastAPI (:30080) + PostgreSQL"]
  App --> Mon["Monitoring\nPrometheus (:9090) + Grafana (:3000) + Loki + Falco"]
  LS --> Comp["Compliance Engine\nProwler + kube-bench -> HTML Report"]
  Kind --> Comp
  Comp --> MCP["FastMCP Server\nShort-lived Token + Audit Log + Human PR Gate"]
  MCP --> Ollama["Ollama Assistant"]
```

For a deeper component breakdown, see [docs/architecture.md](docs/architecture.md).

---

## Technology Choices (One-Sentence Justification)

| Need | Tool Chosen | Rationale |
| :--- | :--- | :--- |
| **API / Target App** | FastAPI + PostgreSQL | FastAPI provides strict Pydantic input validation and native OpenAPI/Prometheus integration backed by relational PostgreSQL persistence. |
| **Cloud Emulator** | LocalStack | LocalStack emulates AWS VPC, S3, KMS, IAM, and EC2 locally at zero cost with full Terraform compatibility. |
| **Kubernetes** | kind (Kubernetes in Docker) | `kind` runs a multi-node Kubernetes cluster inside Docker containers with low memory overhead and declarative Terraform provisioning. |
| **IaC & Hardening** | Terraform + Ansible | Terraform declaratively provisions and detects drift across both AWS and Kubernetes, while Ansible codifies CIS Linux OS hardening. |
| **CI/CD** | GitHub Actions + Local Runner | GitHub Actions automates every security gate on push/PR, mirrored by `scripts/run-pipeline-local.sh` for offline demos. |
| **Secret & SAST** | Gitleaks + Semgrep | Gitleaks blocks leaked credentials in code/history while Semgrep catches OWASP Top 10 and Python anti-patterns pre-build. |
| **IaC Scanning** | Checkov (+ OPA/Rego) | Checkov enforces CIS rules on Terraform before apply, complemented by custom OPA/Rego policies in `security/opa/`. |
| **Supply Chain** | Trivy + Syft + Cosign | Trivy blocks CRITICAL CVEs, Syft generates a CycloneDX SBOM, and Cosign cryptographically signs container images. |
| **Admission Control** | Kyverno | Kyverno natively verifies Cosign signatures and enforces Pod Security Standards (non-root, drop ALL capabilities) in YAML. |
| **Observability** | Prometheus + Grafana + Loki + Falco | Prometheus/Grafana track API/DB health and alerts, Loki centralizes logs, and Falco rules detect container runtime anomalies. |
| **Compliance** | Prowler + kube-bench | Prowler audits AWS posture and kube-bench audits Kubernetes against CIS Benchmarks, mapped to ISO/IEC 27001:2022. |
| **MCP Server & AI** | Python `FastMCP` + Ollama | FastMCP exposes read-only compliance tools and human-gated PR proposals to a local Ollama model with short-lived tokens and audit logs. |

---

## Repository Structure

```text
.
├── .github/workflows/devsecops.yml   # GitHub Actions CI/CD security pipeline
├── app/                              # Target FastAPI + PostgreSQL app, Dockerfile & pytest suite
├── infra/
│   ├── terraform/                    # Single IaC entry point (AWS LocalStack + kind + workloads)
│   └── ansible/hardening.yml         # CIS Linux host hardening playbook
├── security/
│   ├── kyverno/                      # Cosign verification & Pod Security ClusterPolicies
│   ├── opa/                          # Custom OPA/Rego Terraform policy
│   └── falco/                        # Custom runtime detection rules
├── monitoring/                       # Prometheus alerts, Loki config & Grafana dashboards
├── compliance/                       # Prowler/kube-bench parsers, ISO 27001 mapping & HTML report
├── mcp_server/                       # FastMCP server, HMAC token auth, sanitizer & Ollama client
├── scripts/
│   ├── up.sh / down.sh               # One-command full deployment & teardown
│   ├── run-pipeline-local.sh         # Local DevSecOps pipeline execution
│   └── demos/                        # Automated scripts for the 4 required demo scenarios
└── docs/                             # Architecture & STRIDE/MCP Threat Models
```

---

## One-Command Installation & Usage

### Prerequisites
- Linux with Docker (`>= 24.x`), Python 3.10+, `curl`, and 8–16 GB RAM.
- `scripts/install-tools.sh` automatically installs `terraform`, `kind`, `kubectl`, and `cosign` locally into `.bin/` without requiring `sudo`.

### Deploy the Full Platform (One Command)
```bash
make up
# or: bash scripts/up.sh
```
This installs local tools, starts LocalStack, the local OCI registry, Prometheus, Loki, and Grafana, builds & signs the target API image with Cosign, provisions the entire AWS + Kubernetes + Kyverno infrastructure via Terraform, and generates the compliance HTML report at `artifacts/compliance-report.html`.

### Run the Local DevSecOps Pipeline
```bash
make pipeline
```

### Run Unit, Compliance, and MCP Security Tests
```bash
make venv && make test
```

### Tear Down
```bash
make down
```

---

## Demo Scenarios (Reproducible Scripts)

| # | Scenario | Script | Expected Outcome |
| :--- | :--- | :--- | :--- |
| **1** | Secret committed to code | `bash scripts/demos/demo1_secret_blocked.sh` | Gitleaks detects the synthetic AWS key and fails with non-zero exit code. |
| **2** | Unsigned image deployment | `bash scripts/demos/demo2_unsigned_image_rejected.sh` | Kyverno admission webhook rejects the unsigned `nginx` pod in `devsecops-app`. |
| **3** | SSH open to `0.0.0.0/0` | `bash scripts/demos/demo3_open_ssh_blocked.sh` | Checkov fails on `CKV_AWS_24` and blocks Terraform deployment. |
| **4** | Configuration drift | `bash scripts/demos/demo4_config_drift.sh` | `terraform plan -detailed-exitcode` detects manual deletion (exit code `2`) and reconciles it. |

---

## Threat Model & Compliance Mapping

- **Platform STRIDE & MCP Server Threat Model**: See [docs/threat-model.md](docs/threat-model.md).
- **Standards Referenced**:
  - **CIS AWS Foundations Benchmark** (`2.1.1`, `2.1.4`, `2.1.5`, `2.2.1`, `3.9`, `5.2`, `5.4`, `5.6`, `1.16`)
  - **CIS Kubernetes Benchmark** (`4.2.6`, `5.1.6`, `5.2.1`, `5.2.5`, `5.2.6`, `5.3.2`, `5.7.3`)
  - **ISO/IEC 27001:2022** (`A.5.15`, `A.5.21`, `A.8.2`, `A.8.9`, `A.8.15`, `A.8.20`, `A.8.22`, `A.8.24`, `A.8.25`)
  - **NIST CSF & OWASP Top 10 / OWASP Top 10 for LLM Applications**

---

## MCP Compliance Server & Assistant

The FastMCP server (`mcp_server/server.py`) connects to Ollama (`mcp_server/client_ollama.py`) and enforces:
1. **Read-only by default**: `get_compliance_score`, `list_failed_controls`, and `explain_finding` require a `read` token and perform zero mutations.
2. **Human validation gate**: `propose_remediation_pr` requires elevated `propose_pr` scope plus a two-step human `approval_code` confirmation before creating a PR draft artifact.
3. **Short-lived auth & audit logging**: HMAC-SHA256 tokens expire after 5 minutes (max 15 minutes); every tool call is logged to `artifacts/mcp_audit.jsonl`.
4. **Prompt-injection defense**: External scanner strings are sanitized and wrapped in `<untrusted_scan_data>` warnings.

Run the interactive assistant:
```bash
PYTHONPATH=. .venv/bin/python mcp_server/client_ollama.py CIS-AWS-5.2
```

---

## Measured Results

| Metric | Observed Value |
| :--- | :--- |
| **Combined CIS Compliance (Before -> After)** | **11.1%** (2/18) -> **100.0%** (18/18) (**+88.9%**) |
| **Prowler CIS AWS Score (Before -> After)** | **10.0%** (1/10) -> **100.0%** (10/10) |
| **kube-bench CIS K8s Score (Before -> After)** | **12.5%** (1/8) -> **100.0%** (8/8) |
| **Baseline CRITICAL Controls Remediated** | **5** (`CIS-AWS-2.1.5`, `5.2`, `1.16`; `CIS-K8S-5.2.1`, `4.2.6`) -> **0** |
| **Automated Test Suites** | **12 / 12 passed** (`app/tests`: 5/5, `compliance/tests`: 2/2, `mcp_server/tests`: 5/5) |

See [docs/compliance-metrics.md](docs/compliance-metrics.md) for the exact scope and breakdown.
