#!/usr/bin/env bash
set -euo pipefail

# Demo Scenario 1: A simulated AWS secret is introduced and blocked by Gitleaks.
# Uses a temporary directory outside Git history so no secret ever enters Git.
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

cat > "${TMP_DIR}/leaked_config.py" <<'EOF'
# Simulated accidental credential leak (synthetic test value, non-functional)
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
EOF

echo "=== Demo 1: Running Gitleaks against simulated leaked secret ==="
set +e
docker run --rm -v "${TMP_DIR}:/scan" zricethezav/gitleaks:v8.21.2 \
  dir /scan --no-banner
EXIT_CODE=$?
set -e

if [ "${EXIT_CODE}" -ne 0 ]; then
  echo "[PASS] Gitleaks detected the secret and blocked the pipeline (exit code ${EXIT_CODE})."
else
  echo "[FAIL] Expected Gitleaks to block the simulated secret!"
  exit 1
fi
