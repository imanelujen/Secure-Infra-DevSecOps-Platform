#!/usr/bin/env bash
set -euo pipefail

# One-command full platform deployment:
# 1) Install local CLI tools (.bin) & Python venv
# 2) Start LocalStack, local OCI registry, Prometheus, Loki, Grafana
# 3) Build, scan, push & Cosign-sign target API image
# 4) Provision AWS (LocalStack) + kind cluster + PostgreSQL + target API via Terraform
# 5) Apply Kyverno Cosign signature verification & Pod hardening policies
# 6) Generate before/after compliance audit HTML report

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="${ROOT_DIR}/.bin:${PATH}"
export AWS_ACCESS_KEY_ID=test
export AWS_SECRET_ACCESS_KEY=test
export AWS_DEFAULT_REGION=eu-west-1

DEPLOY_START=$(date +%s)

bash "${ROOT_DIR}/scripts/install-tools.sh"

if [ ! -d "${ROOT_DIR}/.venv" ]; then
  python3 -m venv "${ROOT_DIR}/.venv"
  "${ROOT_DIR}/.venv/bin/pip" install --quiet --upgrade pip
  "${ROOT_DIR}/.venv/bin/pip" install --quiet -r "${ROOT_DIR}/app/requirements.txt" -r "${ROOT_DIR}/mcp_server/requirements.txt" pyyaml
fi

echo "[1/6] Starting LocalStack, OCI Registry, Prometheus, Loki, Grafana..."
docker compose -f "${ROOT_DIR}/docker-compose.yml" up -d

echo "[2/6] Waiting for LocalStack health..."
for i in $(seq 1 30); do
  if curl -sf http://localhost:4566/_localstack/health >/dev/null 2>&1; then
    break
  fi
  sleep 2
done

echo "[3/6] Building & signing target API image..."
IMAGE_TAG="localhost:5001/devsecops-target-api:1.0.0"
docker build -t "${IMAGE_TAG}" "${ROOT_DIR}/app"
docker push "${IMAGE_TAG}"

if [ ! -f "${ROOT_DIR}/cosign.key" ]; then
  COSIGN_PASSWORD="" cosign generate-key-pair --output-key-prefix "${ROOT_DIR}/cosign"
fi
COSIGN_PASSWORD="" cosign sign --yes --key "${ROOT_DIR}/cosign.key" "${IMAGE_TAG}"

echo "[4/6] Provisioning infrastructure via Terraform..."
cd "${ROOT_DIR}/infra/terraform"
terraform init -input=false
terraform apply -auto-approve -var="app_image=${IMAGE_TAG}"

KUBECONFIG_PATH="${ROOT_DIR}/infra/terraform/devsecops-cluster-config"
export KUBECONFIG="${KUBECONFIG_PATH}"

# Connect local registry container to kind network so cluster pulls localhost:5001 images
docker network connect kind devsecops-registry 2>/dev/null || true

echo "[5/6] Applying Kyverno Cosign verification and Pod hardening policies..."
PUB_KEY_INDENTED=$(sed 's/^/                      /' "${ROOT_DIR}/cosign.pub")
python3 - <<EOF
from pathlib import Path
tpl = Path("${ROOT_DIR}/security/kyverno/verify-signed-images.yaml").read_text()
pub = Path("${ROOT_DIR}/cosign.pub").read_text().strip()
indented = "\n".join("                      " + line for line in pub.splitlines())
Path("/tmp/verify-signed-images-rendered.yaml").write_text(tpl.replace("                      __COSIGN_PUBLIC_KEY__", indented))
EOF
kubectl apply -f /tmp/verify-signed-images-rendered.yaml
kubectl apply -f "${ROOT_DIR}/security/kyverno/disallow-privileged.yaml"
kubectl apply -f "${ROOT_DIR}/security/kyverno/require-non-root.yaml"

echo "[6/6] Generating Compliance Audit Report..."
mkdir -p "${ROOT_DIR}/artifacts"
PYTHONPATH="${ROOT_DIR}" "${ROOT_DIR}/.venv/bin/python" \
  "${ROOT_DIR}/compliance/report_generator.py" \
  --output "${ROOT_DIR}/artifacts/compliance-report.html"

DEPLOY_END=$(date +%s)
echo ""
echo "=========================================================="
echo " Platform deployed in $((DEPLOY_END - DEPLOY_START))s!"
echo " - Target API + UI : http://localhost:30080"
echo " - Grafana         : http://localhost:3000"
echo " - Prometheus      : http://localhost:9090"
echo " - LocalStack      : http://localhost:4566"
echo " - Audit Report    : ${ROOT_DIR}/artifacts/compliance-report.html"
echo "=========================================================="
