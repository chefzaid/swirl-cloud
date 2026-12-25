#!/bin/bash
# Shared Vault signing-key loader, ssh-agent lifecycle and Prometheus textfile
# metrics for scheduled evidence jobs (scripts/audit-seal-daily.sh and
# scripts/evidence-pack-monthly.sh).
# shellcheck disable=SC2034 # Globals are read by the scripts that source this library.

SOURCE_DIR="${SWIRL_EVIDENCE_SOURCE:-/usr/local/lib/swirl-cloud/source}"
EVIDENCE_DIR="${SWIRL_EVIDENCE_DIR:-/var/lib/swirl-cloud/evidence}"
TOKEN_FILE="${SWIRL_VAULT_TOKEN_FILE:-/var/lib/swirl-cloud/vault-bootstrap-token}"
METRICS_DIR="${SWIRL_METRICS_DIR:-/var/lib/node_exporter/textfile_collector}"
VAULT_LIB="${SWIRL_VAULT_LIB:-/usr/local/lib/swirl-cloud/vault-access.sh}"
PLATFORM_FILES_LIB="${SWIRL_PLATFORM_FILES_LIB:-/usr/local/lib/swirl-cloud/platform-files.sh}"
TSA_ENV="${SWIRL_EVIDENCE_TSA_ENV:-/etc/swirl-cloud/evidence-tsa.env}"
KEY_PATH=secret/platform/evidence-signing
export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"

work_dir=""
agent_pid=""
vault_pod=""
EVIDENCE_TSA_URL=""
EVIDENCE_TSA_CA=""
tsa_args=()

evidence_fail() { echo "$EVIDENCE_JOB_LABEL: $*" >&2; exit 1; }

write_metrics() {
  local status="$1" now previous_success="" temporary
  now="$(date +%s)"
  if [[ -r "$METRICS_FILE" ]]; then
    previous_success="$(awk -v name="${EVIDENCE_METRIC_PREFIX}_last_success_timestamp_seconds" '$1 == name {print $2}' "$METRICS_FILE")"
  fi
  [[ "$status" != 0 ]] || previous_success="$now"
  mkdir -p "$METRICS_DIR"
  [[ ! -L "$METRICS_FILE" ]] || { echo "$EVIDENCE_JOB_LABEL: refusing to write metrics through symlink: $METRICS_FILE" >&2; return 1; }
  temporary="$(mktemp "$METRICS_DIR/.${EVIDENCE_METRIC_PREFIX}.XXXXXX")"
  if {
    printf '# HELP %s_last_run_timestamp_seconds %s\n' "$EVIDENCE_METRIC_PREFIX" "$EVIDENCE_HELP_RUN"
    printf '# TYPE %s_last_run_timestamp_seconds gauge\n' "$EVIDENCE_METRIC_PREFIX"
    printf '%s_last_run_timestamp_seconds %s\n' "$EVIDENCE_METRIC_PREFIX" "$now"
    printf '# HELP %s_last_run_exit_code %s\n' "$EVIDENCE_METRIC_PREFIX" "$EVIDENCE_HELP_EXIT"
    printf '# TYPE %s_last_run_exit_code gauge\n' "$EVIDENCE_METRIC_PREFIX"
    printf '%s_last_run_exit_code %s\n' "$EVIDENCE_METRIC_PREFIX" "$status"
    if [[ -n "$previous_success" ]]; then
      printf '# HELP %s_last_success_timestamp_seconds %s\n' "$EVIDENCE_METRIC_PREFIX" "$EVIDENCE_HELP_SUCCESS"
      printf '# TYPE %s_last_success_timestamp_seconds gauge\n' "$EVIDENCE_METRIC_PREFIX"
      printf '%s_last_success_timestamp_seconds %s\n' "$EVIDENCE_METRIC_PREFIX" "$previous_success"
    fi
  } > "$temporary" && chmod 0644 "$temporary" && mv -f "$temporary" "$METRICS_FILE"; then
    :
  else
    rm -f -- "$temporary"
    return 1
  fi
}

# Invoked by the EXIT trap.
# shellcheck disable=SC2329
cleanup() {
  local status=$?
  [[ -z "$agent_pid" ]] || kill "$agent_pid" 2>/dev/null || true
  [[ -z "$work_dir" ]] || rm -rf -- "$work_dir"
  write_metrics "$status"
  exit "$status"
}

evidence_runner_setup() {
  EVIDENCE_JOB_LABEL="$1"
  EVIDENCE_METRIC_PREFIX="$2"
  METRICS_FILE="$METRICS_DIR/${EVIDENCE_METRIC_PREFIX}.prom"
  EVIDENCE_HELP_RUN="$3"
  EVIDENCE_HELP_EXIT="$4"
  EVIDENCE_HELP_SUCCESS="$5"
  local required_script="$6"

  work_dir="$(mktemp -d)"
  trap cleanup EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM

  [[ ! -L "$TOKEN_FILE" ]] || evidence_fail "refusing symlinked Vault bootstrap token file: $TOKEN_FILE"
  [[ -s "$TOKEN_FILE" ]] || evidence_fail "the Vault bootstrap token is missing from $TOKEN_FILE"
  [[ -f "$SOURCE_DIR/$required_script" ]] || evidence_fail "no platform source under $SOURCE_DIR; rerun configure-evidence-schedule.sh"

  # shellcheck source=vault-access.sh
  source "$VAULT_LIB"
  # What this run writes is recorded for AIDE's weekly report (scripts/lib/platform-files.sh).
  if [[ -r "$PLATFORM_FILES_LIB" ]]; then
    # shellcheck source=platform-files.sh
    source "$PLATFORM_FILES_LIB"
  else
    # Fallback stubs invoked by callers when platform-files.sh is absent.
    # shellcheck disable=SC2329
    record_platform_tree() { echo "[WARN] $PLATFORM_FILES_LIB is missing; rerun configure-evidence-schedule.sh" >&2; }
    # shellcheck disable=SC2329
    record_platform_files() { record_platform_tree "$@"; }
  fi
  # An outside time-stamping authority, when configured (configure-evidence-schedule.sh --tsa-url).
  if [[ -r "$TSA_ENV" ]]; then
    # shellcheck source=/dev/null
    source "$TSA_ENV"
  fi
  tsa_args=()
  [[ -z "$EVIDENCE_TSA_URL" ]] || tsa_args=(--tsa-url "$EVIDENCE_TSA_URL" --tsa-ca "$EVIDENCE_TSA_CA")
}

vault_field() {
  printf '%s\n' "$(< "$TOKEN_FILE")" | kubectl exec -i -n infra "$vault_pod" -- sh -ceu '
    IFS= read -r VAULT_TOKEN
    export VAULT_TOKEN VAULT_ADDR=http://127.0.0.1:8200
    vault kv get -field="$2" "$1"
  ' sh "$KEY_PATH" "$1"
}

evidence_runner_load_signing_key() {
  vault_pod="$(vault_runtime_pod infra)" || evidence_fail 'Vault is not reachable or is sealed'
  vault_field public_key > "$work_dir/evidence.pub" || evidence_fail "no signing key at Vault $KEY_PATH; rerun configure-evidence-schedule.sh"
  grep -Eq '^ssh-ed25519 [A-Za-z0-9+/=]+' "$work_dir/evidence.pub" || evidence_fail "the public key at Vault $KEY_PATH is not an ed25519 key"

  eval "$(ssh-agent -s -a "$work_dir/agent.sock")" >/dev/null
  agent_pid="$SSH_AGENT_PID"
  # The private key goes from Vault to the agent through a pipe only.
  vault_field private_key | ssh-add -q - || evidence_fail "the private key at Vault $KEY_PATH could not be loaded"
}
