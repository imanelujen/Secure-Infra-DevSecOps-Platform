#!/usr/bin/env bash
set -euo pipefail

# Runs the full DevSecOps CI pipeline locally using Docker-packaged security scanners.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="${ROOT_DIR}/.bin:${PATH}"
mkdir -p "${ROOT_DIR}/artifacts"

PIPELINE_START=$(date +%s)
IMAGE_TAG="localhost:5001/devsecops-target-api:1.0.0"

echo "=== [1/7] Secret Detection (Gitleaks) ==="
docker run --rm -v "${ROOT_DIR}:/repo" zricethezav/gitleaks:v8.21.2 \
  dir /repo --config /repo/.gitleaks.toml --no-banner

echo "=== [2/7] SAST Scan (Semgrep) ==="
docker run --rm -v "${ROOT_DIR}:/src" semgrep/semgrep:1.97.0 \
  semgrep --config p/python --config p/secrets --error --quiet /src/app /src/compliance /src/mcp_server

echo "=== [3/7] IaC Security Scan (Checkov) ==="
docker run --rm -v "${ROOT_DIR}:/tf" bridgecrew/checkov:3.2.300 \
  -d /tf/infra/terraform --framework terraform --quiet --compact

echo "=== [4/7] Unit, Compliance & MCP Tests (Pytest) ==="
if [ -x "${ROOT_DIR}/.venv/bin/pytest" ]; then
  PYTHONPATH="${ROOT_DIR}/app" "${ROOT_DIR}/.venv/bin/pytest" "${ROOT_DIR}/app/tests" -q
  PYTHONPATH="${ROOT_DIR}" "${ROOT_DIR}/.venv/bin/pytest" "${ROOT_DIR}/compliance/tests" "${ROOT_DIR}/mcp_server/tests" -q
else
  echo "[warn] .venv not found; run 'make venv' first to execute pytest locally"
fi

echo "=== [5/7] Build Target Container Image ==="
docker build -t "${IMAGE_TAG}" "${ROOT_DIR}/app"

echo "=== [6/7] Vulnerability Scan (Trivy) & SBOM (Syft) ==="
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  aquasec/trivy:0.57.1 image --severity CRITICAL --ignore-unfixed --exit-code 1 "${IMAGE_TAG}"

docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  anchore/syft:v1.16.0 "${IMAGE_TAG}" -o cyclonedx-json > "${ROOT_DIR}/artifacts/sbom-target-api.cdx.json"

echo "=== [7/7] Sign Image (Cosign) & Generate Compliance Report ==="
if [ -x "$(command -v cosign || true)" ]; then
  if [ ! -f "${ROOT_DIR}/cosign.key" ]; then
    COSIGN_PASSWORD="" cosign generate-key-pair --output-key-prefix "${ROOT_DIR}/cosign"
  fi
  if docker ps --format '{{.Names}}' | grep -q '^devsecops-registry$'; then
    docker push "${IMAGE_TAG}"
    COSIGN_PASSWORD="" cosign sign --yes --key "${ROOT_DIR}/cosign.key" "${IMAGE_TAG}"
  else
    echo "[info] Local registry not running; skipping push/remote sign (run 'make up' first)."
  fi
fi

if [ -x "${ROOT_DIR}/.venv/bin/python" ]; then
  PYTHONPATH="${ROOT_DIR}" "${ROOT_DIR}/.venv/bin/python" \
    "${ROOT_DIR}/compliance/report_generator.py" \
    --output "${ROOT_DIR}/artifacts/compliance-report.html"
fi

PIPELINE_END=$(date +%s)
echo "=== Pipeline PASSED in $((PIPELINE_END - PIPELINE_START))s ==="
