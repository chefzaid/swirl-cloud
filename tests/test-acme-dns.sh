#!/usr/bin/env bash
# Guard the DNS step before ACME orders (scripts/lib/acme-dns.sh, ADR 0042): the
# hosts are those the rendered platform (and, with the company applications, corp)
# Ingresses serve with the platform certificate, as the chart orders them; the wait
# returns once every name resolves and warns with the missing ones after its bound.
# The engine runs the step for TLS_SOURCE=acme only, after Traefik.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
info() { printf 'INFO %s\n' "$*" >> "$STATE/log"; }
warn() { printf 'WARN %s\n' "$*" >> "$STATE/log"; }
# shellcheck source=../scripts/lib/acme-dns.sh
source "$ROOT/scripts/lib/acme-dns.sh"

mkdir -p "$STATE/k8s/platform" "$STATE/k8s/corp"
cat > "$STATE/k8s/platform/a.yaml" <<'YAML'
apiVersion: v1
kind: Service
metadata: {name: x}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: tools}
spec:
  tls:
  - hosts: [grafana.example.com, argocd.example.com]
    secretName: example-com-tls
  - hosts: [other.example.com]
    secretName: someone-else
YAML
cat > "$STATE/k8s/corp/b.yaml" <<'YAML'
kind: Ingress
metadata: {name: odoo, namespace: corp}
spec:
  tls:
  - hosts: [odoo.example.com]
    secretName: example-com-tls
YAML
[[ "$(acme_platform_hosts "$STATE/k8s" example-com-tls false | paste -sd,)" == argocd.example.com,grafana.example.com ]] ||
    fail "Wrong hosts without the company applications: $(acme_platform_hosts "$STATE/k8s" example-com-tls false)"
[[ "$(acme_platform_hosts "$STATE/k8s" example-com-tls true | paste -sd,)" == argocd.example.com,grafana.example.com,odoo.example.com ]] ||
    fail 'corp hosts are missing with the company applications'

# getent stands in for DNS: names listed in $STATE/resolves resolve.
getent() { grep -qx "$2" "$STATE/resolves"; }
printf 'a.example.com\nb.example.com\n' > "$STATE/resolves"
acme_wait_for_dns 0 a.example.com b.example.com || fail 'Resolving names are reported missing'
: > "$STATE/log"
ACME_DNS_POLL_SECONDS=0
if acme_wait_for_dns 0 a.example.com c.example.com; then fail 'A missing name passes'; fi
grep -q '^WARN These names do not resolve yet: c.example.com\.' "$STATE/log" || fail "The missing name is not named: $(cat "$STATE/log")"

{ grep -q 'if \[\[ "$TLS_SOURCE" == acme \]\]; then' "$ROOT/install-control-plane.sh" &&
    grep -q '"$PLATFORM_RELEASE_SCRIPT" cert-manager' "$ROOT/install-control-plane.sh"; } ||
    fail 'The engine does not install cert-manager for TLS_SOURCE=acme'
grep -q 'if \[\[ "$TLS_SOURCE" == self-signed && ' "$ROOT/install-control-plane.sh" ||
    fail 'The engine writes a self-signed certificate for another TLS_SOURCE'
printf '[PASS] ACME DNS step\n'
