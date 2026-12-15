# Platform Architecture (4-Block DevSecOps Design)

```mermaid
flowchart LR
  Dev["Developer Git Push"] --> CI["CI/CD DevSecOps Pipeline\nGitleaks | Semgrep | Checkov | Pytest | Trivy"]
  CI --> Supply["Supply Chain\nDocker Build -> Syft SBOM -> Cosign Sign"]
  Supply --> Registry["Local OCI Registry (:5001)"]
  CI --> TF["Terraform IaC"]
  TF --> AWS["LocalStack AWS\nVPC, Flow Logs, SG, KMS, S3, IAM, EC2"]
  TF --> K8S["kind Kubernetes Cluster"]
  Registry --> Kyverno["Kyverno Admission Control\nVerify Cosign Signature + PSS Restricted"]
  Kyverno --> App["Target Workload\nFastAPI (:30080) + PostgreSQL"]
  App --> Mon["Monitoring & Runtime\nPrometheus (:9090) + Grafana (:3000) + Loki + Falco"]
  AWS --> Comp["Compliance Engine\nProwler + kube-bench -> CIS / ISO 27001 HTML Report"]
  K8S --> Comp
  Comp --> MCP["MCP Compliance Server (FastMCP)\nShort-lived Token + Audit Log + Human PR Gate"]
  MCP --> LLM["Ollama Assistant"]
```

## The 4 Architectural Blocks

1. **Infrastructure Engineering (IaC & Cloud)**:
   - Terraform provisions all AWS resources in LocalStack (`modules/network`, `modules/aws_hardened`) and the local `kind` Kubernetes cluster + workloads (`modules/kubernetes_cluster`).
   - Ansible (`infra/ansible/hardening.yml`) provides the CIS Linux host hardening baseline.
2. **CI/CD & DevSecOps (Automation & Supply Chain)**:
   - GitHub Actions (`.github/workflows/devsecops.yml`) and local runner (`scripts/run-pipeline-local.sh`) block secrets (Gitleaks), code vulnerabilities (Semgrep), IaC misconfigurations (Checkov), failing tests (Pytest), and CRITICAL CVEs (Trivy).
   - Every container build generates a CycloneDX SBOM (`Syft`) and is cryptographically signed (`Cosign`).
3. **Infrastructure Security (Hardening & Admission Control)**:
   - Kyverno enforces Cosign signature verification (`verify-signed-images.yaml`), non-root execution, capability dropping, and `allowPrivilegeEscalation: false`.
   - Kubernetes NetworkPolicies enforce default-deny ingress/egress in `devsecops-app`.
4. **Operations, Monitoring & GRC (Observability, Compliance, MCP)**:
   - Prometheus scrapes `/metrics` from the FastAPI target app and evaluates alert rules (`TargetAPIDown`, `TargetDatabaseDisconnected`, `HighHTTP5xxErrorRate`).
   - Grafana provisions dashboards and connects to Prometheus + Loki; Falco rules monitor runtime container anomalies.
   - `compliance/` aggregates Prowler and kube-bench outputs into a before/after CIS + ISO 27001 HTML report.
   - `mcp_server/` exposes read-only compliance inspection and human-approved remediation PR proposals to an Ollama assistant.
