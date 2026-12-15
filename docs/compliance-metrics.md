# Compliance & Verification Metrics

## 1. Automated CIS & ISO 27001 Compliance Results

Measured by `compliance/audit_runner.py` across the baseline (pre-hardening) and hardened Prowler + kube-bench datasets (`compliance/sample_reports/`):

| Metric | Baseline (Before Hardening) | Hardened (After Remediation) | Delta |
| :--- | :---: | :---: | :---: |
| **Combined CIS Compliance** | **11.1%** (2 / 18 passed) | **100.0%** (18 / 18 passed) | **+88.9%** |
| **Prowler (CIS AWS Foundations)** | 10.0% (1 / 10 passed) | 100.0% (10 / 10 passed) | +90.0% |
| **kube-bench (CIS Kubernetes)** | 12.5% (1 / 8 passed) | 100.0% (8 / 8 passed) | +87.5% |
| **Baseline CRITICAL Findings** | 5 (`CIS-AWS-2.1.5`, `5.2`, `1.16`; `CIS-K8S-5.2.1`, `4.2.6`) | 0 | -5 |

Generated HTML report: `artifacts/compliance-report.html`.

## 2. Automated Test Suite Results

Executed in `.venv` (Python 3.14.4, `pytest 9.2.0`):
- `app/tests/test_api.py`: **5 / 5 passed** (health/readiness probes, security headers, CRUD lifecycle, SQLi-style input rejection, `/metrics` Prometheus exposition).
- `compliance/tests/test_compliance.py`: **2 / 2 passed** (before/after CIS scoring, HTML report generation).
- `mcp_server/tests/test_mcp_server.py`: **5 / 5 passed** (read-only tools + JSONL audit log, tampered/expired token rejection, scope enforcement, two-step human approval PR gate, prompt-injection sanitization).
- All 8 shell scripts passed `bash -n`, and all 13 YAML manifests parsed cleanly via `yaml.safe_load`.

## 3. Live Stack & Container Scanner Execution Note

Full end-to-end deployment (`make up` -> LocalStack + `kind` + Terraform + Kyverno) and containerized scanner pulls (`make pipeline` -> Gitleaks, Semgrep, Checkov, Trivy, Syft) are scripted and ready to run on demand via:
- `make up` (`scripts/up.sh`)
- `make pipeline` (`scripts/run-pipeline-local.sh`)
- `bash scripts/demos/demo1_secret_blocked.sh` .. `demo4_config_drift.sh`
