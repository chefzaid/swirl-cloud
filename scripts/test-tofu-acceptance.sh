#!/usr/bin/env bash
# End-to-end OpenTofu acceptance test against a live Swirl Cloud /v1 API.
# Builds the Go provider if missing, starts an isolated scripts/cloud-api.py,
# and executes real `tofu apply` (create + in-place resize/replica scale) + `tofu destroy`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PROVIDER_BIN="${REPO_ROOT}/opentofu/providers/terraform-provider-swirlcloud/bin/terraform-provider-swirlcloud"

if [[ ! -x "$PROVIDER_BIN" ]]; then
  bash "${SCRIPT_DIR}/build-tofu-provider.sh"
fi

TMP_DIR="$(mktemp -d)"
API_PID=""
cleanup() {
  if [[ -n "$API_PID" ]]; then
    kill "$API_PID" >/dev/null 2>&1 || true
    wait "$API_PID" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

cat > "${TMP_DIR}/tokens.json" <<'EOF'
{
  "tofu-acceptance-token": {
    "actor": "tofu-ci@swirl.example",
    "role": "owner"
  }
}
EOF

PORT=18943
python3 "${SCRIPT_DIR}/cloud-api.py" \
  --db "${TMP_DIR}/cp.db" \
  --catalog "${REPO_ROOT}/config/cloud-sizes.yaml" \
  --token-file "${TMP_DIR}/tokens.json" \
  --bind 127.0.0.1 \
  --port "$PORT" \
  --rate-limit 0 \
  --drift-sweep-interval-seconds 0 \
  --status-sync-interval-seconds 0 >"${TMP_DIR}/api.log" 2>&1 &
API_PID=$!

for _ in $(seq 1 30); do
  if curl -sf --max-time 5 "http://127.0.0.1:${PORT}/v1/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done
curl -sf --max-time 5 "http://127.0.0.1:${PORT}/v1/health" >/dev/null

mkdir -p "${TMP_DIR}/work"
cat > "${TMP_DIR}/tofurc" <<EOF
provider_installation {
  dev_overrides {
    "registry.opentofu.org/swirl-cloud/swirlcloud" = "/provider-bin"
  }
  direct {}
}
EOF

cat > "${TMP_DIR}/work/main.tf" <<EOF
terraform {
  required_providers {
    swirlcloud = {
      source = "registry.opentofu.org/swirl-cloud/swirlcloud"
    }
  }
}

provider "swirlcloud" {
  endpoint = "http://127.0.0.1:${PORT}"
  token    = "tofu-acceptance-token"
  org      = "acme"
  project  = "tofu-e2e"
}

data "swirlcloud_capabilities" "live" {}

resource "swirlcloud_postgres" "orders" {
  name          = "orders-db"
  size          = "pg-hobby-1"
  region        = "eu-west-1"
  read_replicas = 0
  tags = {
    env = "acceptance"
  }
}

resource "swirlcloud_bucket" "media" {
  name   = "media-store"
  size   = "bkt-standard-100"
  region = "eu-west-1"
}

resource "swirlcloud_qdrant" "vectors" {
  name   = "rag-vectors"
  size   = "qd-starter-1"
  region = "eu-west-1"
}

resource "swirlcloud_ferretdb" "docs" {
  name   = "app-docs"
  size   = "fdb-hobby-1"
  region = "eu-west-1"
}

resource "swirlcloud_kubernetes" "app_cluster" {
  name   = "tenant-k8s"
  size   = "k8s-starter"
  region = "eu-west-1"
}

output "driver" {
  value = data.swirlcloud_capabilities.live.driver
}

output "pg_id" {
  value = swirlcloud_postgres.orders.id
}

output "qdrant_id" {
  value = swirlcloud_qdrant.vectors.id
}

output "ferretdb_id" {
  value = swirlcloud_ferretdb.docs.id
}

output "k8s_id" {
  value = swirlcloud_kubernetes.app_cluster.id
}
EOF

run_tofu() {
  if command -v tofu >/dev/null 2>&1; then
    TF_CLI_CONFIG_FILE="${TMP_DIR}/tofurc" tofu -chdir="${TMP_DIR}/work" "$@"
  else
    docker run --rm --network host \
      -v "${TMP_DIR}/work:/work" \
      -v "${TMP_DIR}/tofurc:/etc/tofurc:ro" \
      -v "$(dirname "$PROVIDER_BIN"):/provider-bin:ro" \
      -e TF_CLI_CONFIG_FILE=/etc/tofurc \
      -w /work \
      ghcr.io/opentofu/opentofu:1.9.1 "$@"
  fi
}

if command -v tofu >/dev/null 2>&1; then
  sed -i "s|/provider-bin|$(dirname "$PROVIDER_BIN")|g" "${TMP_DIR}/tofurc"
fi

echo "[tofu-e2e] Step 1: tofu apply (create postgres + bucket + qdrant + ferretdb + kubernetes)"
run_tofu apply -auto-approve

echo "[tofu-e2e] Step 2: tofu apply (in-place resize pg-hobby-1 -> pg-standard-2 + read_replicas=2)"
sed -i 's/pg-hobby-1/pg-standard-2/g; s/read_replicas = 0/read_replicas = 2/g' "${TMP_DIR}/work/main.tf"
run_tofu apply -auto-approve

echo "[tofu-e2e] Step 3: tofu destroy (clean teardown)"
run_tofu destroy -auto-approve

echo "[tofu-e2e] ALL OPENTOFU ACCEPTANCE CHECKS PASSED!"
