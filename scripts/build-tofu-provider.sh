#!/usr/bin/env bash
# Build and test the real Go OpenTofu/Terraform provider (terraform-provider-swirlcloud).
# Uses local `go` if present, or falls back to a containerized Go 1.24 build via `docker`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PROVIDER_DIR="${REPO_ROOT}/opentofu/providers/terraform-provider-swirlcloud"
OUT_BIN="${OUT_BIN:-${PROVIDER_DIR}/bin/terraform-provider-swirlcloud}"

mkdir -p "$(dirname "$OUT_BIN")"

if command -v go >/dev/null 2>&1; then
  cd "$PROVIDER_DIR"
  go mod tidy
  go test -v ./...
  CGO_ENABLED=0 go build -o "$OUT_BIN" .
  printf '[tofu-provider] Built %s via local go\n' "$OUT_BIN"
elif command -v docker >/dev/null 2>&1; then
  docker run --rm \
    -v "${PROVIDER_DIR}:/src" \
    -w /src \
    golang:1.24-bookworm \
    sh -ceu 'go mod tidy && go test -v ./... && CGO_ENABLED=0 go build -o /src/bin/terraform-provider-swirlcloud .'
  printf '[tofu-provider] Built %s via golang:1.24-bookworm container\n' "$OUT_BIN"
else
  printf '[tofu-provider] ERROR: neither go nor docker is available\n' >&2
  exit 1
fi
