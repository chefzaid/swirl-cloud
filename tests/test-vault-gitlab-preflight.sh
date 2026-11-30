#!/usr/bin/env bash
# configure-vault.sh and configure-gitlab-ci.sh check what they are given before
# they change Vault, GitLab or this host: the SSO bootstrap login and password
# (together, valid), control characters or a line break in supplied passwords,
# the registry-retention token lifetime, and what repository sync needs (the
# public HTTPS address, a GitHub token without a terminal); the Vault token file
# is checked before a GitLab administrator token is created. Stub sudo, kubectl
# and curl record each call and stop at the first change.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin"; mkdir -p "$BIN"
cat > "$BIN/sudo" <<'STUB'
#!/usr/bin/env bash
echo "sudo $*" >> "$CALLS"
[[ "$1" == test ]] && { [[ -n "${TOKEN_FILE_PRESENT:-}" ]]; exit; }
echo "FIRST CHANGE" >> "$CALLS"; exit 97
STUB
cat > "$BIN/kubectl" <<'STUB'
#!/usr/bin/env bash
echo "kubectl $*" >> "$CALLS"
case "$*" in
  *" get "*|"get "*) exit 0 ;;
  *) echo "FIRST CHANGE" >> "$CALLS"; exit 97 ;;
esac
STUB
printf '#!/usr/bin/env bash\necho "curl $*" >> "$CALLS"\necho "FIRST CHANGE" >> "$CALLS"\nexit 97\n' > "$BIN/curl"
printf '#!/usr/bin/env bash\nexit 0\n' > "$BIN/systemctl"
chmod +x "$BIN"/*

refused() {
  local script="$1" message="$2"; shift 2
  : > "$STATE/calls"
  if env PATH="$BIN:$PATH" CALLS="$STATE/calls" PLATFORM_DOMAIN=example.com "$@" bash "$ROOT/scripts/$script" \
      < /dev/null > "$STATE/out" 2>&1; then
    fail "$script accepted: $*"
  fi
  grep -q -- "$message" "$STATE/out" || fail "$script: expected '$message' for $*: $(cat "$STATE/out")"
  ! grep -q 'FIRST CHANGE' "$STATE/calls" || fail "$script changed something before refusing $*: $(cat "$STATE/calls")"
}

vault=configure-vault.sh
refused $vault 'at least 12 characters' KEYCLOAK_SSO_BOOTSTRAP_USERNAME=admin KEYCLOAK_SSO_BOOTSTRAP_PASSWORD=short
refused $vault 'must be supplied together' KEYCLOAK_SSO_BOOTSTRAP_USERNAME=admin
refused $vault 'ELASTIC_ADMIN_PASSWORD holds a control character' "ELASTIC_ADMIN_PASSWORD=$(printf 'abc\001def')"
refused $vault 'PLATFORM_UI_PASSWORD cannot hold a line break' "PLATFORM_UI_PASSWORD=$(printf 'abc\ndef')"

gitlab=configure-gitlab-ci.sh
ci=(GITLAB_URL=http://10.43.0.5 VAULT_POD=vault-0 GITLAB_ADMIN_TOKEN=glpat-test)
refused $gitlab 'RETENTION_TOKEN_LIFETIME_DAYS must be' "${ci[@]}" RETENTION_TOKEN_LIFETIME_DAYS=1y
refused $gitlab 'RETENTION_TOKEN_LIFETIME_DAYS must be' "${ci[@]}" RETENTION_TOKEN_LIFETIME_DAYS=400
refused $gitlab 'public HTTPS GitLab address' "${ci[@]}" CONFIGURE_REPOSITORY_SYNC=true GITHUB_ADMIN_TOKEN=x TOKEN_FILE_PRESENT=1
refused $gitlab 'Set GITHUB_ADMIN_TOKEN' "${ci[@]}" CONFIGURE_REPOSITORY_SYNC=true GITLAB_PUBLIC_URL=https://gitlab.example.com TOKEN_FILE_PRESENT=1
# The Vault token file is checked before a GitLab administrator token is made.
refused $gitlab 'Vault bootstrap token is missing' GITLAB_URL=http://10.43.0.5 VAULT_POD=vault-0
grep -q 'gitlab-rails\|kubectl get deployment/gitlab' "$STATE/calls" && fail 'A GitLab administrator token was requested before the Vault token check'

printf '[PASS] Vault and GitLab CI inputs checked before any change\n'
