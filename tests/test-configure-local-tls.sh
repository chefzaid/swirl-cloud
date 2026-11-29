#!/usr/bin/env bash
# Guard scripts/configure-local-tls.sh with stand-in libraries: it ensures the
# wildcard TLS Secret in infra and apps, in corp only with --apps-enabled true,
# and refuses other arguments and a missing or malformed PLATFORM_DOMAIN.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
mkdir -p "$STATE/scripts/lib"
cp "$ROOT/scripts/configure-local-tls.sh" "$STATE/scripts/"
cat > "$STATE/scripts/lib/platform-identity.sh" <<'LIB'
platform_identity_load() { :; }
platform_identity_defaults() { TLS_SECRET_NAME="${TLS_SECRET_NAME:-wildcard-tls}"; }
LIB
cat > "$STATE/scripts/lib/tls.sh" <<'LIB'
ensure_tls_secret() { printf '%s\n' "$*" >> "$CALLS"; }
LIB
run() { rm -f "$STATE/calls"; env CALLS="$STATE/calls" "$@" bash "$STATE/scripts/configure-local-tls.sh" "${args[@]}"; }

args=()
run PLATFORM_DOMAIN=example.com || fail 'A valid domain is refused'
[[ "$(cat "$STATE/calls")" == $'infra wildcard-tls example.com *.example.com\napps wildcard-tls example.com *.example.com' ]] || \
    fail "Unexpected secrets: $(cat "$STATE/calls")"

args=(--apps-enabled true)
run PLATFORM_DOMAIN=example.com || fail '--apps-enabled true fails'
grep -Fqx 'corp wildcard-tls example.com *.example.com' "$STATE/calls" || fail 'corp gets no certificate with the apps enabled'
args=(--apps-enabled false)
run PLATFORM_DOMAIN=example.com || fail '--apps-enabled false fails'
! grep -q '^corp ' "$STATE/calls" || fail 'corp gets a certificate with the apps off'

for bad in "--apps-enabled" "--apps-enabled maybe" "--other true"; do
    read -r -a args <<< "$bad"
    status=0; run PLATFORM_DOMAIN=example.com 2>/dev/null || status=$?
    [[ $status == 2 ]] || fail "Arguments '$bad' are accepted (exit $status)"
done
args=()
for domain in "" "localhost" "Example.COM" "-bad.example.com" "example.com;rm"; do
    status=0; run PLATFORM_DOMAIN="$domain" 2>/dev/null || status=$?
    [[ $status == 2 ]] || fail "Domain '$domain' is accepted (exit $status)"
    [[ ! -e "$STATE/calls" ]] || fail "Domain '$domain' created a secret"
done

printf '[PASS] Local TLS secrets\n'
