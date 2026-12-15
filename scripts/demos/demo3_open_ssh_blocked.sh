#!/usr/bin/env bash
set -euo pipefail

# Demo Scenario 3: SSH open to 0.0.0.0/0 is blocked by Checkov IaC security scan.
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

cat > "${TMP_DIR}/open_ssh.tf" <<'EOF'
resource "aws_security_group" "insecure_bastion" {
  name        = "insecure-bastion"
  description = "Intentionally vulnerable SG exposing SSH to the internet"

  ingress {
    description = "Open SSH to the world"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
EOF

echo "=== Demo 3: Running Checkov against Terraform exposing SSH on 0.0.0.0/0 ==="
set +e
docker run --rm -v "${TMP_DIR}:/tf" bridgecrewio/checkov:3.2.300 \
  -d /tf --framework terraform --check CKV_AWS_24 --compact
EXIT_CODE=$?
set -e

if [ "${EXIT_CODE}" -ne 0 ]; then
  echo "[PASS] Checkov blocked SSH open to 0.0.0.0/0 (CKV_AWS_24, exit code ${EXIT_CODE})."
else
  echo "[FAIL] Expected Checkov to block open SSH!"
  exit 1
fi
