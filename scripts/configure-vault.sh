#!/bin/bash
set -euo pipefail
# What this script writes on the host is recorded for AIDE's weekly report
# (lib/platform-files.sh, shipped beside it to other nodes).
if [[ -r "$(dirname "${BASH_SOURCE[0]}")/lib/platform-files.sh" ]]; then
    # shellcheck source=lib/platform-files.sh
    source "$(dirname "${BASH_SOURCE[0]}")/lib/platform-files.sh"
else
    record_platform_files() { echo "[WARN] lib/platform-files.sh is missing; AIDE will count these as findings: $*" >&2; }
fi
set +x

NAMESPACE="${1:-infra}"
VAULT_POD="${VAULT_POD:-vault-0}"
VAULT_ADDR="http://127.0.0.1:8200"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PLATFORM_CONFIG="$REPO_ROOT/config/platform.env"
if [[ -r "$PLATFORM_CONFIG" ]]; then
  # shellcheck source=config/platform.env
  source "$PLATFORM_CONFIG"
fi
PLATFORM_DOMAIN="${PLATFORM_DOMAIN:-${DEFAULT_PLATFORM_DOMAIN:-}}"
# shellcheck source=lib/platform-identity.sh
source "$SCRIPT_DIR/lib/platform-identity.sh"
platform_identity_load
platform_identity_defaults
platform_identity_validate
SSO_ADMIN_LIBRARY="$SCRIPT_DIR/lib/sso-admin.sh"
VAULT_STATE_DIR="${VAULT_STATE_DIR:-/var/lib/swirl-cloud}"
VAULT_UNSEAL_KEY_FILE="$VAULT_STATE_DIR/vault-unseal-key"
VAULT_BOOTSTRAP_TOKEN_FILE="$VAULT_STATE_DIR/vault-bootstrap-token"
VAULT_HA_ENABLED="${VAULT_HA_ENABLED:-${HIGH_AVAILABILITY_ENABLED:-false}}"

info()  { echo -e "\033[0;32m[INFO]\033[0m  $*"; }
warn()  { echo -e "\033[1;33m[WARN]\033[0m  $*"; }
error() { echo -e "\033[0;31m[ERROR]\033[0m $*"; exit 1; }

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || error "Required command not found: $1"
}

vault_cmd() {
  kubectl exec -n "$NAMESPACE" "$VAULT_POD" -- env VAULT_ADDR="$VAULT_ADDR" vault "$@"
}

vault_cmd_auth() {
  local token="$1"
  shift
  { printf '%s\n' "$token"; } | kubectl exec -i -n "$NAMESPACE" "$VAULT_POD" -- sh -ceu '
    IFS= read -r VAULT_TOKEN
    export VAULT_TOKEN VAULT_ADDR="$1"
    shift
    exec vault "$@"
  ' sh "$VAULT_ADDR" "$@"
}

vault_stdin_auth() {
  local token="$1"
  shift
  { printf '%s\n' "$token"; cat; } | kubectl exec -i -n "$NAMESPACE" "$VAULT_POD" -- sh -ceu '
    IFS= read -r VAULT_TOKEN
    export VAULT_TOKEN VAULT_ADDR="$1"
    shift
    exec vault "$@" -
  ' sh "$VAULT_ADDR" "$@"
}

# A JSON string of $1, built with shell builtins only, so no other process's
# arguments ever hold the value.
json_string() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  value="${value//$'\n'/\\n}"
  value="${value//$'\r'/\\r}"
  value="${value//$'\t'/\\t}"
  [[ "$value" != *[$'\001'-$'\037']* ]] || error "A Vault value holds a control character."
  printf '"%s"' "$value"
}

# vault_kv_write TOKEN put|patch PATH KEY VALUE [KEY VALUE ...]: the values
# reach Vault as JSON on standard input, never in kubectl's or vault's
# arguments, which every user of the server can read in the process list.
vault_kv_write() {
  local token="$1" verb="$2" path="$3" body="" separator="" key value
  shift 3
  while (( $# >= 2 )); do
    # A refusal inside $(...) exits only that subshell: stop here too.
    key="$(json_string "$1")" || exit 1
    value="$(json_string "$2")" || exit 1
    body+="$separator$key:$value"
    separator=","
    shift 2
  done
  (( $# == 0 )) || error "vault_kv_write needs KEY VALUE pairs"
  printf '{%s}\n' "$body" | vault_stdin_auth "$token" kv "$verb" "$path"
}

generate_secret() {
  openssl rand -base64 36 | tr -d '\n' | tr '/+' 'ab' | cut -c1-32
}

install_host_secret() {
  local value="$1"
  local destination="$2"
  local destination_dir="${destination%/*}"
  local tmp="${destination}.tmp.$$"

  # Write to a root-only sibling file and replace atomically: no copy in /tmp,
  # and works on both GNU and uutils coreutils install (which fails on /dev/stdin
  # when the destination already exists).
  sudo install -d -o root -g root -m 0700 "$destination_dir"
  sudo rm -f -- "$tmp"
  sudo install -o root -g root -m 0600 /dev/null "$tmp"
  printf '%s' "$value" | sudo tee "$tmp" >/dev/null
  sudo mv -f -- "$tmp" "$destination"
}

install_host_unseal_service() {
  sudo install -d -o root -g root -m 0700 "$VAULT_STATE_DIR"
  sudo install -o root -g root -m 0750 \
    "$REPO_ROOT/scripts/vault-unseal.sh" /usr/local/sbin/swirl-cloud-vault-unseal
  sudo install -o root -g root -m 0644 \
    "$REPO_ROOT/config/host/swirl-cloud-vault-unseal.service" /etc/systemd/system/swirl-cloud-vault-unseal.service
  sudo install -o root -g root -m 0644 \
    "$REPO_ROOT/config/host/swirl-cloud-vault-unseal.timer" /etc/systemd/system/swirl-cloud-vault-unseal.timer
  sudo systemctl daemon-reload
  sudo systemctl enable --now swirl-cloud-vault-unseal.timer >/dev/null
  # Not the unseal key and token beside it: their hashes have no place in a list.
  record_platform_files /usr/local/sbin/swirl-cloud-vault-unseal /etc/systemd/system/swirl-cloud-vault-unseal.{service,timer} \
    /etc/systemd/system/timers.target.wants/swirl-cloud-vault-unseal.timer
}

require_cmd kubectl
require_cmd jq
require_cmd openssl
require_cmd sudo
require_cmd systemctl
[[ "$PLATFORM_DOMAIN" =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$ ]] || \
  error "Set PLATFORM_DOMAIN to the cluster's public base domain."
[[ -r "$SSO_ADMIN_LIBRARY" ]] || error "Shared SSO administrator library not found: $SSO_ADMIN_LIBRARY"
# shellcheck source=scripts/lib/sso-admin.sh
source "$SSO_ADMIN_LIBRARY"

# Supplied values are checked before Vault or this host changes.
if [[ -n "${KEYCLOAK_SSO_BOOTSTRAP_USERNAME:-}" || -n "${KEYCLOAK_SSO_BOOTSTRAP_PASSWORD:-}" ]]; then
  [[ -n "${KEYCLOAK_SSO_BOOTSTRAP_USERNAME:-}" && -n "${KEYCLOAK_SSO_BOOTSTRAP_PASSWORD:-}" ]] || \
    error "KEYCLOAK_SSO_BOOTSTRAP_USERNAME and KEYCLOAK_SSO_BOOTSTRAP_PASSWORD must be supplied together."
  sso_admin_validate_username "$KEYCLOAK_SSO_BOOTSTRAP_USERNAME" || error "$SSO_ADMIN_VALIDATION_ERROR"
  sso_admin_validate_password "$KEYCLOAK_SSO_BOOTSTRAP_PASSWORD" "$KEYCLOAK_SSO_BOOTSTRAP_USERNAME" || \
    error "$SSO_ADMIN_VALIDATION_ERROR"
fi
for supplied in ELASTIC_SUPERUSER_PASSWORD ELASTIC_ADMIN_PASSWORD PLATFORM_UI_USERNAME PLATFORM_UI_PASSWORD; do
  [[ -z "${!supplied:-}" ]] || (json_string "${!supplied}" >/dev/null) || error "$supplied holds a control character."
done
[[ "${PLATFORM_UI_PASSWORD:-}" != *$'\n'* ]] || error "PLATFORM_UI_PASSWORD cannot hold a line break."

sudo install -d -o root -g root -m 0700 "$VAULT_STATE_DIR"

# Any surviving peer is enough to configure. An empty replacement vault-0 must
# never lead to initializing a second cluster.
if sudo test -s "$VAULT_UNSEAL_KEY_FILE"; then
  sudo env VAULT_NAMESPACE="$NAMESPACE" VAULT_UNSEAL_KEY_FILE="$VAULT_UNSEAL_KEY_FILE" \
    KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}" bash "$SCRIPT_DIR/vault-unseal.sh" || \
    warn "Some Vault peers are still joining or unsealing."
fi
vault_pods="$(kubectl get pods -n "$NAMESPACE" \
  -l app.kubernetes.io/name=vault,app.kubernetes.io/instance=vault,component=server -o json)"
while IFS= read -r candidate; do
  candidate_status="$(timeout "${VAULT_EXEC_TIMEOUT:-10s}" kubectl --request-timeout=10s exec -n "$NAMESPACE" "$candidate" -- \
    env VAULT_CLIENT_TIMEOUT=5s VAULT_ADDR="$VAULT_ADDR" vault status -format=json 2>/dev/null || true)"
  if jq -e '.initialized == true' <<< "$candidate_status" >/dev/null 2>&1; then
    VAULT_POD="$candidate"
    break
  fi
done < <(jq -r '.items[] | select(.status.phase == "Running") |
  select(any(.metadata.ownerReferences[]?; .kind == "StatefulSet" and .name == "vault")) |
  .metadata.name | select(test("^vault-[0-9]+$"))' <<< "$vault_pods")

# Vault sign-in through Keycloak. Vault checks the discovery URL when the config is
# written, so a first installation, which configures Vault before Keycloak runs or
# before public DNS reaches this cluster, defers it with a warning: the installer
# retries after the platform services (VAULT_SSO_ONLY=true), and the bootstrap
# token keeps working meanwhile.
configure_vault_sso() {
  local discovery_url="https://keycloak.$PLATFORM_DOMAIN/auth/realms/$KEYCLOAK_REALM" client_secret output
  client_secret="$(vault_cmd_auth "$root_token" kv get -field=vault_client_secret secret/infra/keycloak)"

  if ! vault_cmd_auth "$root_token" auth list -format=json | jq -e '."oidc/"' >/dev/null 2>&1; then
    info "Enabling Vault OIDC authentication..."
    vault_cmd_auth "$root_token" auth enable oidc >/dev/null
  fi

  info "Configuring Vault OIDC authentication against the $KEYCLOAK_REALM Keycloak realm..."
  # The client secret reaches Vault as JSON on standard input, never in an argument.
  local discovery_json secret_json
  discovery_json="$(json_string "$discovery_url")" || exit 1
  secret_json="$(json_string "$client_secret")" || exit 1
  if ! output="$(printf '{"oidc_discovery_url":%s,"oidc_client_id":"vault","oidc_client_secret":%s,"default_role":"platform-admin"}\n' \
      "$discovery_json" "$secret_json" | vault_stdin_auth "$root_token" write auth/oidc/config 2>&1 >/dev/null)"; then
    if [[ "${VAULT_SSO_ONLY:-false}" == "true" ]] || [[ "$output" != *"oidc discovery URL"* ]]; then
      error "Vault rejected its OIDC configuration: $output"
    fi
    warn "Vault SSO sign-in waits until Keycloak answers at $discovery_url; the installer retries after the platform services, or rerun ./install.sh."
  fi

  cat <<'EOF' | vault_stdin_auth "$root_token" policy write platform-admin >/dev/null
path "*" {
  capabilities = ["create", "read", "update", "patch", "delete", "list", "sudo"]
}
EOF

  jq -n --arg redirect_uri "https://vault.$PLATFORM_DOMAIN/ui/vault/auth/oidc/oidc/callback" '
    {
      role_type: "oidc",
      bound_audiences: ["vault"],
      allowed_redirect_uris: [$redirect_uri, "http://localhost:8250/oidc/callback"],
      user_claim: "preferred_username",
      groups_claim: "groups",
      oidc_scopes: ["openid", "profile", "email", "groups"],
      bound_claims: {groups: "platform-admins"},
      policies: ["platform-admin"],
      ttl: "1h",
      max_ttl: "8h"
    }
  ' | vault_stdin_auth "$root_token" write auth/oidc/role/platform-admin >/dev/null
}

info "Waiting for Vault pod ($VAULT_POD) to be running..."
kubectl wait --for=jsonpath='{.status.phase}'=Running "pod/$VAULT_POD" -n "$NAMESPACE" --timeout=300s >/dev/null

status_json="$(vault_cmd status -format=json 2>/dev/null || true)"
[[ -n "$status_json" ]] || error "Unable to read Vault status."
initialized="$(echo "$status_json" | jq -r '.initialized')"
sealed="$(echo "$status_json" | jq -r '.sealed')"

if [[ "$initialized" != "true" ]]; then
  if sudo test -s "$VAULT_UNSEAL_KEY_FILE" || sudo test -s "$VAULT_BOOTSTRAP_TOKEN_FILE"; then
    error "Vault recovery material already exists but no initialized peer is reachable. Restore or join the existing Raft cluster; refusing to initialize or replace its credentials."
  fi
  info "Initializing Vault..."
  init_json="$(vault_cmd operator init -key-shares=1 -key-threshold=1 -format=json)"
  unseal_key="$(echo "$init_json" | jq -r '.unseal_keys_b64[0]')"
  root_token="$(echo "$init_json" | jq -r '.root_token')"
  install_host_secret "$unseal_key" "$VAULT_UNSEAL_KEY_FILE"
  install_host_secret "$root_token" "$VAULT_BOOTSTRAP_TOKEN_FILE"
  unset init_json
  info "Stored Vault initialization material in root-only host files."
fi

sudo test -s "$VAULT_UNSEAL_KEY_FILE" || error "Missing $VAULT_UNSEAL_KEY_FILE. Restore the Vault unseal key before continuing."
sudo test -s "$VAULT_BOOTSTRAP_TOKEN_FILE" || error "Missing $VAULT_BOOTSTRAP_TOKEN_FILE. Restore the Vault bootstrap token before continuing."

unseal_key="$(sudo cat "$VAULT_UNSEAL_KEY_FILE")"
root_token="$(sudo cat "$VAULT_BOOTSTRAP_TOKEN_FILE")"

if [[ "$sealed" == "true" ]]; then
  info "Unsealing Vault..."
  # Use the API over stdin: operator unseal needs a terminal, and a key argument
  # would show in exec metadata.
  printf '%s' "$unseal_key" | jq -Rs '{key: .}' | \
    kubectl exec -i -n "$NAMESPACE" "$VAULT_POD" -- \
      env VAULT_ADDR="$VAULT_ADDR" vault write -format=json sys/unseal - >/dev/null
fi

status_json="$(vault_cmd status -format=json 2>/dev/null || true)"
[[ -n "$status_json" ]] || error "Unable to read Vault status after unseal."

sealed="$(echo "$status_json" | jq -r '.sealed')"
[[ "$sealed" == "false" ]] || error "Vault remains sealed after unseal attempt."

if [[ "${VAULT_SSO_ONLY:-false}" == "true" ]]; then
  configure_vault_sso
  exit 0
fi

if [[ "$VAULT_HA_ENABLED" == true ]]; then
  info "Joining and unsealing all Vault Raft peers..."
  for (( attempt=0; attempt<60; attempt++ )); do
    sudo env VAULT_NAMESPACE="$NAMESPACE" VAULT_UNSEAL_KEY_FILE="$VAULT_UNSEAL_KEY_FILE" \
      KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}" bash "$SCRIPT_DIR/vault-unseal.sh" || true
    if VAULT_STATE_DIR="$VAULT_STATE_DIR" "$SCRIPT_DIR/configure-vault-ha.sh" --namespace "$NAMESPACE" --verify; then break; fi
    sleep 5
  done
  (( attempt < 60 )) || error "Vault has not reached three healthy Raft voters."
fi

if ! vault_cmd_auth "$root_token" audit list -format=json | jq -e '."stdout/"' >/dev/null 2>&1; then
  info "Enabling the Vault stdout audit device..."
  vault_cmd_auth "$root_token" audit enable -path=stdout file \
    file_path=stdout \
    format=json \
    elide_list_responses=true \
    hmac_accessor=false >/dev/null
fi

if ! vault_cmd_auth "$root_token" audit list -format=json | jq -e '."file/"' >/dev/null 2>&1; then
  if kubectl exec -n "$NAMESPACE" "$VAULT_POD" -- test -w /vault/audit; then
    info "Enabling the persistent Vault file audit device..."
    vault_cmd_auth "$root_token" audit enable -path=file file \
      file_path=/vault/audit/vault-audit.log \
      mode=0600 \
      format=json \
      elide_list_responses=true \
      hmac_accessor=false >/dev/null
  else
    warn "Persistent audit storage is not writable at /vault/audit; stdout auditing remains active."
  fi
fi

if ! vault_cmd_auth "$root_token" secrets list -format=json | jq -e '."secret/"' >/dev/null 2>&1; then
  info "Enabling Vault KV v2 engine at path 'secret/'..."
  vault_cmd_auth "$root_token" secrets enable -path=secret kv-v2 >/dev/null
fi

if ! vault_cmd_auth "$root_token" auth list -format=json | jq -e '."kubernetes/"' >/dev/null 2>&1; then
  info "Enabling Kubernetes auth method..."
  vault_cmd_auth "$root_token" auth enable kubernetes >/dev/null
fi

info "Configuring Kubernetes auth backend..."
# With the reviewer JWT and CA unset, Vault (whose service account has
# system:auth-delegator) re-reads its projected token and CA as they rotate.
vault_cmd_auth "$root_token" write auth/kubernetes/config \
  kubernetes_host="https://kubernetes.default.svc:443" \
  token_reviewer_jwt="" \
  kubernetes_ca_cert="" >/dev/null

cat <<'EOF' | vault_stdin_auth "$root_token" policy write external-secrets-policy >/dev/null
path "secret/data/infra/*" {
  capabilities = ["read"]
}

path "secret/metadata/infra/*" {
  capabilities = ["read", "list"]
}

path "secret/data/corp/*" {
  capabilities = ["read"]
}

path "secret/metadata/corp/*" {
  capabilities = ["read", "list"]
}

path "secret/data/platform/*" {
  capabilities = ["read"]
}

path "secret/metadata/platform/*" {
  capabilities = ["read", "list"]
}

# Evidence signing key is restricted to the evidence-runner role alone.
path "secret/data/platform/evidence-signing" {
  capabilities = ["deny"]
}

path "secret/metadata/platform/evidence-signing" {
  capabilities = ["deny"]
}

path "secret/data/apps/*" {
  capabilities = ["read"]
}

path "secret/metadata/apps/*" {
  capabilities = ["read"]
}
EOF

vault_cmd_auth "$root_token" write auth/kubernetes/role/external-secrets-role \
  bound_service_account_names=external-secrets \
  bound_service_account_namespaces="$NAMESPACE" \
  audience=vault \
  policies=external-secrets-policy \
  ttl=24h >/dev/null

# Credential ages for Prometheus (k8s/platform/credential-age.yaml): KV metadata
# only, never a value (owner's decision, 2026-11-29).
cat <<'EOF' | vault_stdin_auth "$root_token" policy write credential-age-policy >/dev/null
path "secret/metadata/*" {
  capabilities = ["list", "read"]
}
EOF

vault_cmd_auth "$root_token" write auth/kubernetes/role/credential-age \
  bound_service_account_names=credential-age \
  bound_service_account_namespaces="$NAMESPACE" \
  audience=vault \
  policies=credential-age-policy \
  token_ttl=5m \
  token_max_ttl=15m >/dev/null

# Cloud Console write-only + metadata application secrets & HYOK Transit kill-switch (TODO §67 B):
# strictly scoped to secret/data/apps/* (no read!), secret/metadata/apps/*, and
# transit/keys/hyok-* lifecycle/config (NO export, NO encrypt/decrypt).
# Never grants access to secret/data/infra/* or reading plaintext values.
if ! vault_cmd_auth "$root_token" secrets list -format=json 2>/dev/null | jq -e 'has("transit/")' >/dev/null 2>&1; then
  info "Enabling Vault transit secrets engine for HYOK and field encryption"
  vault_cmd_auth "$root_token" secrets enable transit >/dev/null
fi

cat <<'EOF' | vault_stdin_auth "$root_token" policy write cloud-control-plane-apps-kv >/dev/null
path "secret/data/apps/*" {
  capabilities = ["create", "update", "patch", "delete"]
}

path "secret/metadata/apps/*" {
  capabilities = ["create", "update", "read", "list", "delete"]
}

path "transit/keys/hyok-*" {
  capabilities = ["create", "read", "update"]
}

path "transit/keys/hyok-*/config" {
  capabilities = ["update"]
}

path "transit/keys/hyok-*/rotate" {
  capabilities = ["update"]
}

path "database/creds/app-*" {
  capabilities = ["read"]
}

path "database/roles" {
  capabilities = ["list"]
}

path "database/roles/app-*" {
  capabilities = ["read"]
}
EOF

vault_cmd_auth "$root_token" write auth/kubernetes/role/cloud-control-plane \
  bound_service_account_names=cloud-control-plane \
  bound_service_account_namespaces="$NAMESPACE" \
  audience=vault \
  policies=cloud-control-plane-apps-kv \
  token_ttl=5m \
  token_max_ttl=15m >/dev/null

postgres_default_username="${POSTGRES_DEFAULT_USERNAME:-admin}"
postgres_default_password="${POSTGRES_DEFAULT_PASSWORD:-}"
postgres_secret="$(kubectl get secret postgres-secret -n "$NAMESPACE" --ignore-not-found -o json)"
postgres_runtime_username="$(jq -r '.data.POSTGRES_USER // "" | @base64d' <<< "$postgres_secret")"
postgres_runtime_password="$(jq -r '.data.POSTGRES_PASSWORD // "" | @base64d' <<< "$postgres_secret")"
if kubectl get clusters.postgresql.cnpg.io postgres-ha -n "$NAMESPACE" >/dev/null 2>&1; then
  [[ -n "$postgres_runtime_username" && -n "$postgres_runtime_password" ]] || \
    error "PostgreSQL HA exists but canonical postgres-secret is incomplete; restore its credentials before configuring Vault."
elif [[ -z "$postgres_runtime_username" || -z "$postgres_runtime_password" ]]; then
  postgres_runtime_username="$(kubectl exec -n "$NAMESPACE" deployment/postgres -- printenv POSTGRES_USER 2>/dev/null || true)"
  postgres_runtime_password="$(kubectl exec -n "$NAMESPACE" deployment/postgres -- printenv POSTGRES_PASSWORD 2>/dev/null || true)"
fi
unset postgres_secret
[[ -n "$postgres_default_password" ]] || postgres_default_password="$(generate_secret)"

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/postgres >/dev/null 2>&1; then
  info "Seeding Vault secret: infra/postgres"
  vault_kv_write "$root_token" put secret/infra/postgres username "${postgres_runtime_username:-$postgres_default_username}" \
    password "${postgres_runtime_password:-$postgres_default_password}" >/dev/null
fi

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/postgres | jq -e '.data.data.username' >/dev/null 2>&1; then
  vault_kv_write "$root_token" patch secret/infra/postgres username "${postgres_runtime_username:-$postgres_default_username}" >/dev/null
fi

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/postgres | jq -e '.data.data.password' >/dev/null 2>&1; then
  vault_kv_write "$root_token" patch secret/infra/postgres password "${postgres_runtime_password:-$postgres_default_password}" >/dev/null
fi

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/mongodb >/dev/null 2>&1; then
  info "Seeding Vault secret: infra/mongodb"
  vault_kv_write "$root_token" put secret/infra/mongodb root_username "admin" \
    root_password "$(generate_secret)" >/dev/null
fi

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/cloud-control-plane-iam >/dev/null 2>&1; then
  info "Seeding Vault secret: infra/cloud-control-plane-iam"
  vault_kv_write "$root_token" put secret/infra/cloud-control-plane-iam \
    client_secret "$(generate_secret)" >/dev/null
fi

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/odoo >/dev/null 2>&1; then
  info "Seeding Vault secret: infra/odoo"
  vault_kv_write "$root_token" put secret/infra/odoo database_username "odoo" \
    database_password "$(generate_secret)" \
    admin_password "$(generate_secret)" \
    database_master_password "$(generate_secret)" >/dev/null
fi

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/sonarqube >/dev/null 2>&1; then
  info "Seeding Vault secret: infra/sonarqube"
  sonar_password="$(generate_secret)"
  vault_kv_write "$root_token" put secret/infra/sonarqube postgresql_password "$sonar_password" \
    jdbc_password "$sonar_password" >/dev/null
fi

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/grafana >/dev/null 2>&1; then
  info "Seeding Vault secret: infra/grafana"
  vault_kv_write "$root_token" put secret/infra/grafana admin_password "$(generate_secret)" >/dev/null
fi

# Encrypts longhorn-encrypted volumes. Created once and never rotated: volumes
# and their backups cannot be opened without it (docs/security.md).
if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/longhorn >/dev/null 2>&1; then
  info "Seeding Vault secret: infra/longhorn"
  vault_kv_write "$root_token" put secret/infra/longhorn volume_encryption_key "$(openssl rand -base64 48 | tr -d '\n')" >/dev/null
fi

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/monitoring >/dev/null 2>&1; then
  info "Seeding Vault secret: infra/monitoring"
  vault_kv_write "$root_token" put secret/infra/monitoring gitlab_alert_token "$(openssl rand -hex 16)" >/dev/null
fi

# Mail stays off until configure-platform-mail.py stores a relay (ADR 0029).
# Every field exists so the platform-mail ExternalSecrets sync without mail.
if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/smtp >/dev/null 2>&1; then
  info "Seeding Vault secret: infra/smtp (platform mail off)"
  vault_kv_write "$root_token" put secret/infra/smtp enabled false \
    host "" \
    port 465 \
    tls ssl \
    username "" \
    password "" \
    from_address "" \
    from_name "" \
    alert_to "" >/dev/null
fi

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/keycloak >/dev/null 2>&1; then
  info "Seeding Vault secret: infra/keycloak"
  keycloak_admin_password="$(generate_secret)"
  keycloak_user_password="$(generate_secret)"
  keycloak_client_secret="$(generate_secret)"
  realm_export_json="$(
    # Generated secrets reach jq through its environment, not its arguments.
    keycloak_user_password="$keycloak_user_password" keycloak_client_secret="$keycloak_client_secret" jq -cn \
      --arg platform_domain "$PLATFORM_DOMAIN" \
      '{
        realm: "application",
        enabled: true,
        users: [
          {
            username: "user",
            enabled: true,
            email: "user@example.com",
            firstName: "Test",
            lastName: "User",
            credentials: [
              {
                type: "password",
                value: env.keycloak_user_password,
                temporary: false
              }
            ],
            realmRoles: ["user"],
            clientRoles: {
              account: ["view-profile", "manage-account"]
            }
          }
        ],
        roles: {
          realm: [
            {
              name: "user",
              description: "User role"
            },
            {
              name: "admin",
              description: "Admin role"
            }
          ]
        },
        clients: [
          {
            clientId: "api-gateway",
            enabled: true,
            clientAuthenticatorType: "client-secret",
            secret: env.keycloak_client_secret,
            redirectUris: [
              "http://localhost:8080/login/oauth2/code/keycloak",
              "http://api-gateway:8080/login/oauth2/code/keycloak",
              ("https://*." + $platform_domain + "/login/oauth2/code/keycloak")
            ],
            webOrigins: [
              "http://localhost:8080",
              ("https://*." + $platform_domain)
            ],
            standardFlowEnabled: true,
            implicitFlowEnabled: false,
            directAccessGrantsEnabled: true,
            serviceAccountsEnabled: true,
            publicClient: false,
            protocol: "openid-connect"
          },
          {
            clientId: "application-web",
            enabled: true,
            publicClient: true,
            redirectUris: [("https://app." + $platform_domain + "/*")],
            webOrigins: [("https://app." + $platform_domain)],
            standardFlowEnabled: true,
            directAccessGrantsEnabled: true
          }
        ]
      }'
  )"
  vault_kv_write "$root_token" put secret/infra/keycloak admin_username "admin" \
    admin_password "$keycloak_admin_password" \
    realm_export_json "$realm_export_json" >/dev/null
fi

# Keycloak ignores startup import for an existing realm, so the SSO realm is
# reconciled after startup. Installer admin credentials win on reruns;
# generated OIDC client secrets stay stable once seeded.
keycloak_sso_secret_json="$(vault_cmd_auth "$root_token" kv get -format=json secret/infra/keycloak)"
requested_sso_username="${KEYCLOAK_SSO_BOOTSTRAP_USERNAME:-}"
requested_sso_password="${KEYCLOAK_SSO_BOOTSTRAP_PASSWORD:-}"

if [[ -n "$requested_sso_username" || -n "$requested_sso_password" ]]; then
  requested_sso_email="$(sso_admin_primary_email "$requested_sso_username" "$PLATFORM_DOMAIN")"
  requested_sso_display_name="Platform Administrator"

  if ! password="$requested_sso_password" jq -e \
      --arg username "$requested_sso_username" \
      --arg email "$requested_sso_email" \
      --arg display_name "$requested_sso_display_name" \
      '.data.data.sso_bootstrap_username == $username and
       .data.data.sso_bootstrap_password == env.password and
       .data.data.sso_primary_email == $email and
       .data.data.sso_display_name == $display_name' \
      <<<"$keycloak_sso_secret_json" >/dev/null; then
    info "Updating the managed Keycloak platform administrator in Vault"
    vault_kv_write "$root_token" patch secret/infra/keycloak sso_bootstrap_username "$requested_sso_username" \
    sso_bootstrap_password "$requested_sso_password" \
    sso_primary_email "$requested_sso_email" \
    sso_display_name "$requested_sso_display_name" >/dev/null
    keycloak_sso_secret_json="$(vault_cmd_auth "$root_token" kv get -format=json secret/infra/keycloak)"
  fi
fi

existing_sso_username="$(jq -r '.data.data.sso_bootstrap_username // empty' <<<"$keycloak_sso_secret_json")"
default_sso_username="${requested_sso_username:-${existing_sso_username:-platform-admin}}"
default_sso_password="${requested_sso_password:-$(generate_secret)}"
default_sso_email="$(sso_admin_primary_email "$default_sso_username" "$PLATFORM_DOMAIN")"
declare -A keycloak_sso_defaults=(
  [sso_bootstrap_username]="$default_sso_username"
  [sso_bootstrap_password]="$default_sso_password"
  [sso_primary_email]="$default_sso_email"
  [sso_display_name]="Platform Administrator"
  [oauth2_proxy_client_secret]="$(generate_secret)"
  [oauth2_proxy_cookie_secret]="$(generate_secret)"
  [gitlab_client_secret]="$(generate_secret)"
  [cloudflare_access_client_secret]="$(generate_secret)"
  [grafana_client_secret]="$(generate_secret)"
  [vault_client_secret]="$(generate_secret)"
  [kafka_ui_client_secret]="$(generate_secret)"
  [portainer_client_secret]="$(generate_secret)"
  [odoo_client_secret]="$(generate_secret)"
  [dbgate_client_secret]="$(generate_secret)"
)
for keycloak_sso_field in "${!keycloak_sso_defaults[@]}"; do
  if ! jq -e --arg field "$keycloak_sso_field" '.data.data[$field] | strings | length > 0' \
    <<<"$keycloak_sso_secret_json" >/dev/null; then
    info "Adding Keycloak SSO secret field: $keycloak_sso_field"
    vault_kv_write "$root_token" patch secret/infra/keycloak "$keycloak_sso_field" "${keycloak_sso_defaults[$keycloak_sso_field]}" >/dev/null
  fi
done

configure_vault_sso

unset keycloak_sso_secret_json keycloak_sso_defaults keycloak_sso_field
unset requested_sso_username requested_sso_password requested_sso_email requested_sso_display_name
unset existing_sso_username default_sso_username default_sso_password default_sso_email

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/dbgate >/dev/null 2>&1; then
  info "Seeding Vault secret: infra/dbgate"
  vault_kv_write "$root_token" put secret/infra/dbgate login "admin" \
    password "$(generate_secret)" >/dev/null
fi

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/kafka-ui >/dev/null 2>&1; then
  info "Seeding Vault secret: infra/kafka-ui"
  vault_kv_write "$root_token" put secret/infra/kafka-ui username "admin" \
    password "$(generate_secret)" >/dev/null
fi

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/portainer >/dev/null 2>&1; then
  info "Seeding Vault secret: infra/portainer"
  vault_kv_write "$root_token" put secret/infra/portainer username "admin" \
    password "$(generate_secret)" >/dev/null
fi

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/elasticsearch >/dev/null 2>&1; then
  info "Seeding Vault secret: infra/elasticsearch"
  elastic_superuser_password="${ELASTIC_SUPERUSER_PASSWORD:-$(generate_secret)}"
  elastic_admin_password="${ELASTIC_ADMIN_PASSWORD:-$(generate_secret)}"
  kibana_system_password="$(generate_secret)"
  logstash_writer_password="$(generate_secret)"
  fluent_bit_writer_password="$(generate_secret)"
  grafana_reader_password="$(generate_secret)"
  kibana_bootstrap_password="$(generate_secret)"
  kibana_keycloak_proxy_password="$(generate_secret)"
  ci_observer_password="$(generate_secret)"
  metrics_monitor_password="$(generate_secret)"
  vault_kv_write "$root_token" put secret/infra/elasticsearch elastic_username "elastic" \
    elastic_password "$elastic_superuser_password" \
    admin_username "admin" \
    admin_password "$elastic_admin_password" \
    kibana_system_username "kibana_system" \
    kibana_system_password "$kibana_system_password" \
    logstash_writer_username "logstash_writer" \
    logstash_writer_password "$logstash_writer_password" \
    fluent_bit_writer_username "fluent_bit_writer" \
    fluent_bit_writer_password "$fluent_bit_writer_password" \
    grafana_reader_username "grafana_reader" \
    grafana_reader_password "$grafana_reader_password" \
    kibana_bootstrap_username "kibana_dashboard_bootstrap" \
    kibana_bootstrap_password "$kibana_bootstrap_password" \
    kibana_keycloak_proxy_username "kibana_keycloak_proxy" \
    kibana_keycloak_proxy_password "$kibana_keycloak_proxy_password" \
    ci_observer_username "ci_observer" \
    ci_observer_password "$ci_observer_password" \
    metrics_monitor_username "metrics_monitor" \
    metrics_monitor_password "$metrics_monitor_password" \
    kibana_security_encryption_key "$(generate_secret)" \
    kibana_saved_objects_encryption_key "$(generate_secret)" \
    kibana_reporting_encryption_key "$(generate_secret)" >/dev/null
  unset elastic_superuser_password elastic_admin_password kibana_system_password
  unset logstash_writer_password fluent_bit_writer_password grafana_reader_password
  unset kibana_bootstrap_password kibana_keycloak_proxy_password ci_observer_password
  unset metrics_monitor_password
fi

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/elasticsearch | \
  jq -e '.data.data.metrics_monitor_username and .data.data.metrics_monitor_password' >/dev/null 2>&1; then
  info "Adding the Elasticsearch metrics monitor credential to Vault"
  vault_kv_write "$root_token" patch secret/infra/elasticsearch metrics_monitor_username "metrics_monitor" \
    metrics_monitor_password "$(generate_secret)" >/dev/null
fi

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/elasticsearch | \
  jq -e '.data.data.ci_observer_username and .data.data.ci_observer_password' >/dev/null 2>&1; then
  info "Adding the Elastic CI observer credential to Vault"
  vault_kv_write "$root_token" patch secret/infra/elasticsearch ci_observer_username "ci_observer" \
    ci_observer_password "$(generate_secret)" >/dev/null
fi

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/elasticsearch | \
  jq -e '.data.data.kibana_keycloak_proxy_username and .data.data.kibana_keycloak_proxy_password' >/dev/null 2>&1; then
  info "Adding the Kibana Keycloak proxy credential to Vault"
  vault_kv_write "$root_token" patch secret/infra/elasticsearch kibana_keycloak_proxy_username "kibana_keycloak_proxy" \
    kibana_keycloak_proxy_password "$(generate_secret)" >/dev/null
fi

if ! vault_cmd_auth "$root_token" kv get -format=json secret/infra/platform-ui >/dev/null 2>&1; then
  info "Seeding Vault secret: infra/platform-ui"
  platform_ui_username="${PLATFORM_UI_USERNAME:-admin}"
  platform_ui_password="${PLATFORM_UI_PASSWORD:-$(generate_secret)}"
  # The password reaches openssl on standard input, not in its arguments.
  platform_ui_htpasswd="$platform_ui_username:$(printf '%s\n' "$platform_ui_password" | openssl passwd -apr1 -stdin)"
  vault_kv_write "$root_token" put secret/infra/platform-ui username "$platform_ui_username" \
    password "$platform_ui_password" \
    htpasswd "$platform_ui_htpasswd" >/dev/null
  unset platform_ui_username platform_ui_password platform_ui_htpasswd
fi

install_host_unseal_service
sudo systemctl start swirl-cloud-vault-unseal.service

unset unseal_key root_token
info "Vault bootstrap/configuration completed."
