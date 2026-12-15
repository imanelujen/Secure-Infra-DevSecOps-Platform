#!/usr/bin/env bash
set -euo pipefail

# Demo Scenario 4: Out-of-band configuration drift is detected by Terraform plan and reconciled.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export PATH="${ROOT_DIR}/.bin:${PATH}"
export KUBECONFIG="${ROOT_DIR}/infra/terraform/devsecops-cluster-config"
export AWS_ACCESS_KEY_ID=test
export AWS_SECRET_ACCESS_KEY=test
export AWS_DEFAULT_REGION=eu-west-1

echo "=== Demo 4: Simulating manual configuration drift (deleting NetworkPolicy) ==="
kubectl delete networkpolicy default-deny-all -n devsecops-app --ignore-not-found

echo "=== Detecting drift via terraform plan -detailed-exitcode ==="
cd "${ROOT_DIR}/infra/terraform"
set +e
terraform plan -detailed-exitcode -no-color >/tmp/tf_drift_plan.log
PLAN_EXIT=$?
set -e

if [ "${PLAN_EXIT}" -eq 2 ]; then
  echo "[OK] Configuration drift detected (terraform plan exit code 2)."
else
  echo "[FAIL] Expected drift exit code 2, got ${PLAN_EXIT}."
  exit 1
fi

echo "=== Reconciling drift back to hardened IaC baseline ==="
terraform apply -auto-approve -no-color
echo "[PASS] Configuration drift automatically remediated by Terraform."
