#!/usr/bin/env bash
set -euo pipefail

# Installs Terraform, kind, kubectl, and cosign into local .bin/ without requiring sudo.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${ROOT_DIR}/.bin"
mkdir -p "${BIN_DIR}"

ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64)  GO_ARCH="amd64" ;;
  aarch64) GO_ARCH="arm64" ;;
  *) echo "Unsupported architecture: ${ARCH}"; exit 1 ;;
esac

install_terraform() {
  if command -v terraform >/dev/null 2>&1 || [ -x "${BIN_DIR}/terraform" ]; then
    echo "[ok] terraform already available"
    return
  fi
  local ver="1.9.8"
  echo "[install] terraform ${ver}..."
  curl -fsSL "https://releases.hashicorp.com/terraform/${ver}/terraform_${ver}_linux_${GO_ARCH}.zip" -o /tmp/tf.zip
  python3 -c "import zipfile; zipfile.ZipFile('/tmp/tf.zip').extract('terraform', '${BIN_DIR}')"
  chmod +x "${BIN_DIR}/terraform"
  rm -f /tmp/tf.zip
}

install_kind() {
  if command -v kind >/dev/null 2>&1 || [ -x "${BIN_DIR}/kind" ]; then
    echo "[ok] kind already available"
    return
  fi
  local ver="v0.25.0"
  echo "[install] kind ${ver}..."
  curl -fsSL "https://kind.sigs.k8s.io/dl/${ver}/kind-linux-${GO_ARCH}" -o "${BIN_DIR}/kind"
  chmod +x "${BIN_DIR}/kind"
}

install_kubectl() {
  if command -v kubectl >/dev/null 2>&1 || [ -x "${BIN_DIR}/kubectl" ]; then
    echo "[ok] kubectl already available"
    return
  fi
  local ver
  ver="$(curl -fsSL https://dl.k8s.io/release/stable.txt)"
  echo "[install] kubectl ${ver}..."
  curl -fsSL "https://dl.k8s.io/release/${ver}/bin/linux/${GO_ARCH}/kubectl" -o "${BIN_DIR}/kubectl"
  chmod +x "${BIN_DIR}/kubectl"
}

install_cosign() {
  if command -v cosign >/dev/null 2>&1 || [ -x "${BIN_DIR}/cosign" ]; then
    echo "[ok] cosign already available"
    return
  fi
  local ver="v2.4.1"
  echo "[install] cosign ${ver}..."
  curl -fsSL "https://github.com/sigstore/cosign/releases/download/${ver}/cosign-linux-${GO_ARCH}" -o "${BIN_DIR}/cosign"
  chmod +x "${BIN_DIR}/cosign"
}

install_terraform
install_kind
install_kubectl
install_cosign

echo "[done] Local CLI tools ready in ${BIN_DIR}"
