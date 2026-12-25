#!/usr/bin/env bash
# Provision a dedicated push-scoped GitLab project access token
# (read_registry + write_registry only, Developer role on the platform project
# so it can push, pull, and delete synthetic probe manifests), store it in
# Vault, and enable the 10-minute synthetic OCI push/pull/delete probe timer
# (TODO §38).
#
#   scripts/configure-registry-probe.sh [--rotate] [--run-now]
set -Eeuo pipefail

usage() { sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; }
ROTATE=false
RUN_NOW=false
for arg in "$@"; do
  case "$arg" in
    --rotate) ROTATE=true ;;
    --run-now) RUN_NOW=true ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: Unknown argument: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

fail() { echo "ERROR: $*" >&2; exit 1; }
if [[ $EUID -ne 0 ]]; then
  command -v sudo >/dev/null 2>&1 || fail "sudo is required to configure the registry push/pull probe."
  reexec_args=()
  [[ "$ROTATE" == true ]] && reexec_args+=(--rotate)
  [[ "$RUN_NOW" == true ]] && reexec_args+=(--run-now)
  exec sudo -- "$0" "${reexec_args[@]}"
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB_DIR="${SWIRL_LIB_DIR:-/usr/local/lib/swirl-cloud}"
ETC_DIR="${SWIRL_ETC_DIR:-/etc/swirl-cloud}"
UNIT_DIR="${SWIRL_UNIT_DIR:-/etc/systemd/system}"
METRICS_DIR="${SWIRL_METRICS_DIR:-/var/lib/node_exporter/textfile_collector}"
UNIT=swirl-cloud-registry-probe
DEPLOY_TOKEN_NAME="swirl-registry-push-probe"

# shellcheck source=scripts/lib/platform-files.sh
source "$REPO_ROOT/scripts/lib/platform-files.sh"
# shellcheck source=scripts/lib/vault-access.sh
source "$REPO_ROOT/scripts/lib/vault-access.sh"

for cmd in kubectl python3 install systemctl; do
  command -v "$cmd" >/dev/null 2>&1 || fail "$cmd is required to configure the registry push/pull probe."
done
for file in scripts/registry-push-probe.py scripts/lib/registry_push_probe.py \
  "config/host/$UNIT.service" "config/host/$UNIT.timer"; do
  [[ -f "$REPO_ROOT/$file" ]] || fail "$REPO_ROOT/$file is missing."
done

export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"

PUBLIC_DOMAIN="$(kubectl -n infra get configmap swirl-cloud-identity -o jsonpath='{.data.PLATFORM_DOMAIN}')"
[[ -n "$PUBLIC_DOMAIN" ]] || PUBLIC_DOMAIN="$(kubectl -n infra get configmap swirl-cloud-identity -o jsonpath='{.data.PUBLIC_DOMAIN}')"
GITLAB_GROUP="$(kubectl -n infra get configmap swirl-cloud-identity -o jsonpath='{.data.GITLAB_GROUP_PATH}')"
GITLAB_PROJECT="$(kubectl -n infra get configmap swirl-cloud-identity -o jsonpath='{.data.GITLAB_PROJECT_NAME}')"
[[ -n "$PUBLIC_DOMAIN" && -n "$GITLAB_GROUP" && -n "$GITLAB_PROJECT" ]] || fail "Could not read platform identity from ConfigMap infra/swirl-cloud-identity."

REGISTRY_URL="https://registry.${PUBLIC_DOMAIN}"
PROBE_REPO="${GITLAB_GROUP}/${GITLAB_PROJECT}/registry-probe"
PROJECT_PATH="${GITLAB_GROUP}/${GITLAB_PROJECT}"

install -d -o root -g root -m 0700 "$ETC_DIR"
install -d -o root -g root -m 0755 "$LIB_DIR" "$UNIT_DIR" "$METRICS_DIR"

PROBE_USER=""
PROBE_TOKEN=""
if [[ "$ROTATE" != true && -f "$ETC_DIR/registry-probe.env" && -f "$ETC_DIR/registry-probe.token" ]]; then
  PROBE_USER="$(awk -F= '$1=="REGISTRY_PROBE_USERNAME"{print $2; exit}' "$ETC_DIR/registry-probe.env" || true)"
  PROBE_TOKEN="$(cat "$ETC_DIR/registry-probe.token" 2>/dev/null || true)"
fi

if [[ -z "$PROBE_USER" || -z "$PROBE_TOKEN" ]]; then
  echo "Provisioning dedicated read_registry/write_registry project access token on GitLab project ${PROJECT_PATH}..."
  ruby_script=$(cat <<'RUBY'
require "json"
project = Project.find_by_full_path(ARGV[0])
raise "Project not found: #{ARGV[0]}" unless project
admin = User.admins.active.first || User.find_by(username: "root")
raise "No active GitLab admin user found" unless admin
name = ARGV[1]
# Revoke any prior probe deploy tokens or project access tokens cleanly.
project.deploy_tokens.where(name: name).update_all(revoked: true)
PersonalAccessToken.where(name: name, revoked: false).find_each do |pat|
  pat.revoke! if pat.user&.project_bot? && project.team.member?(pat.user)
end
res = ResourceAccessTokens::CreateService.new(admin, project, {
  name: name,
  scopes: %w[read_registry write_registry],
  access_level: Gitlab::Access::DEVELOPER,
  expires_at: 364.days.from_now.to_date
}).execute
raise "Project access token creation failed: #{res.message}" unless res.success?
pat = res.payload[:access_token]
puts "SWIRL_PROBE_TOKEN" + { username: pat.user.username, token: pat.token, expires_at: pat.expires_at.to_s }.to_json
RUBY
)
  raw_out="$(kubectl -n infra exec deploy/gitlab -c gitlab -- gitlab-rails runner "$ruby_script" "$PROJECT_PATH" "$DEPLOY_TOKEN_NAME")"
  json_line="$(printf '%s\n' "$raw_out" | awk '/^SWIRL_PROBE_TOKEN/{sub(/^SWIRL_PROBE_TOKEN/, ""); print; exit}')"
  [[ -n "$json_line" ]] || fail "GitLab did not return a deploy token."
  PROBE_USER="$(printf '%s' "$json_line" | python3 -c 'import json,sys; print(json.load(sys.stdin)["username"])')"
  PROBE_TOKEN="$(printf '%s' "$json_line" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"

  # Persist in Vault (secret/infra/registry-probe) without exposing values in argv.
  if [[ -r /var/lib/swirl-cloud/vault-bootstrap-token ]]; then
    vault_pod="$(vault_runtime_pod)"
    vault_token="$(cat /var/lib/swirl-cloud/vault-bootstrap-token)"
    vault_payload="$(python3 -c 'import json,sys; print(json.dumps({"username": sys.argv[1], "token": sys.stdin.read().strip(), "repository": sys.argv[2], "registry_url": sys.argv[3], "scopes": "read_registry,write_registry"}))' "$PROBE_USER" "$PROBE_REPO" "$REGISTRY_URL" <<<"$PROBE_TOKEN")"
    kubectl -n infra exec -i "$vault_pod" -c vault -- sh -ec '
      IFS= read -r VAULT_TOKEN
      export VAULT_TOKEN
      exec vault kv put secret/infra/registry-probe -
    ' <<<"${vault_token}"$'\n'"${vault_payload}" >/dev/null
  fi
fi

umask 077
[[ ! -L "$ETC_DIR/registry-probe.token" && ! -L "$ETC_DIR/registry-probe.env" ]] || fail "Refusing symlinked registry probe credential files in $ETC_DIR."
token_tmp="$(mktemp "$ETC_DIR/.registry-probe.token.XXXXXX")"
env_tmp="$(mktemp "$ETC_DIR/.registry-probe.env.XXXXXX")"
cleanup_probe_cfg() {
  rm -f -- "${token_tmp:-}" "${env_tmp:-}"
}
trap cleanup_probe_cfg EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
printf '%s\n' "$PROBE_TOKEN" > "$token_tmp"
chmod 0600 "$token_tmp"
mv -f "$token_tmp" "$ETC_DIR/registry-probe.token"
token_tmp=""
cat > "$env_tmp" <<EOF
REGISTRY_PROBE_URL=$REGISTRY_URL
REGISTRY_PROBE_REPOSITORY=$PROBE_REPO
REGISTRY_PROBE_USERNAME=$PROBE_USER
REGISTRY_PROBE_TOKEN_FILE=$ETC_DIR/registry-probe.token
REGISTRY_PROBE_SCOPES=read_registry,write_registry
EOF
chmod 0600 "$env_tmp"
mv -f "$env_tmp" "$ETC_DIR/registry-probe.env"
env_tmp=""
trap - EXIT HUP INT TERM

copy="$(mktemp -d "$LIB_DIR/.registry-probe.XXXXXX")"
trap 'rm -rf -- "$copy"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
install -d -m 0755 "$copy/scripts/lib"
install -m 0755 "$REPO_ROOT/scripts/registry-push-probe.py" "$copy/scripts/registry-push-probe.py"
install -m 0644 "$REPO_ROOT/scripts/lib/registry_push_probe.py" "$copy/scripts/lib/registry_push_probe.py"
chmod 0755 "$copy"
rm -rf -- "$LIB_DIR/registry-probe.previous"
[[ ! -d "$LIB_DIR/registry-probe" ]] || mv "$LIB_DIR/registry-probe" "$LIB_DIR/registry-probe.previous"
mv "$copy" "$LIB_DIR/registry-probe"
rm -rf -- "$LIB_DIR/registry-probe.previous"
trap - EXIT HUP INT TERM

for unit in "$UNIT.service" "$UNIT.timer"; do
  install -o root -g root -m 0644 "$REPO_ROOT/config/host/$unit" "$UNIT_DIR/$unit"
done
systemctl daemon-reload
systemctl enable --now "$UNIT.timer" >/dev/null

# For AIDE's weekly report: register platform-managed files.
record_platform_tree "$LIB_DIR/registry-probe"
record_platform_files \
  "$LIB_DIR" \
  "$ETC_DIR/registry-probe.env" \
  "$ETC_DIR/registry-probe.token" \
  "$UNIT_DIR/$UNIT.service" \
  "$UNIT_DIR/$UNIT.timer" \
  "$UNIT_DIR/timers.target.wants/$UNIT.timer"

echo "Synthetic Container Registry push/pull/delete probe scheduled every 10 minutes ($UNIT.timer)."
if [[ "$RUN_NOW" == true ]]; then
  systemctl start "$UNIT.service" || fail "registry push/pull/delete probe failed; see: journalctl -u $UNIT.service"
fi
