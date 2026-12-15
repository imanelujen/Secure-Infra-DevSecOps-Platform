#!/usr/bin/env bash
set -euo pipefail

# Demo Scenario 2: An unsigned container image is rejected by Kyverno admission control.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export PATH="${ROOT_DIR}/.bin:${PATH}"
export KUBECONFIG="${ROOT_DIR}/infra/terraform/devsecops-cluster-config"

echo "=== Demo 2: Attempting to deploy an unsigned image in namespace devsecops-app ==="
set +e
kubectl apply -n devsecops-app -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: unsigned-test-pod
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: nginx
      image: nginx:1.27-alpine
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
EOF
EXIT_CODE=$?
set -e

if [ "${EXIT_CODE}" -ne 0 ]; then
  echo "[PASS] Kyverno rejected the unsigned image at Kubernetes admission control."
else
  kubectl delete pod unsigned-test-pod -n devsecops-app --ignore-not-found
  echo "[FAIL] Expected Kyverno to reject the unsigned image!"
  exit 1
fi
