#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="${ROOT_DIR}/.bin:${PATH}"
export AWS_ACCESS_KEY_ID=test
export AWS_SECRET_ACCESS_KEY=test
export AWS_DEFAULT_REGION=eu-west-1

if [ -f "${ROOT_DIR}/infra/terraform/terraform.tfstate" ]; then
  cd "${ROOT_DIR}/infra/terraform"
  terraform destroy -auto-approve || true
fi

docker compose -f "${ROOT_DIR}/docker-compose.yml" down -v || true
echo "[done] Platform stopped and cleaned up."
