#!/bin/bash
# Monthly signed evidence pack (TODO §36). Installed by
# configure-evidence-schedule.sh as /usr/local/sbin/swirl-cloud-evidence-pack
# and run by swirl-cloud-evidence-pack.timer on the control plane.
#
# The signing key lives in Vault at secret/platform/evidence-signing, outside the
# paths External Secrets may read (owner's decision, 2026-11-29). It is read with
# the bootstrap token straight into a throwaway ssh-agent, so no private key file
# is written; ssh-keygen signs the pack's manifest through that agent.
set -euo pipefail
umask 0077

SOURCE_DIR="${SWIRL_EVIDENCE_SOURCE:-/usr/local/lib/swirl-cloud/source}"
EVIDENCE_DIR="${SWIRL_EVIDENCE_DIR:-/var/lib/swirl-cloud/evidence}"
TOKEN_FILE="${SWIRL_VAULT_TOKEN_FILE:-/var/lib/swirl-cloud/vault-bootstrap-token}"
METRICS_DIR="${SWIRL_METRICS_DIR:-/var/lib/node_exporter/textfile_collector}"
VAULT_LIB="${SWIRL_VAULT_LIB:-/usr/local/lib/swirl-cloud/vault-access.sh}"
PLATFORM_FILES_LIB="${SWIRL_PLATFORM_FILES_LIB:-/usr/local/lib/swirl-cloud/platform-files.sh}"
TSA_ENV="${SWIRL_EVIDENCE_TSA_ENV:-/etc/swirl-cloud/evidence-tsa.env}"
KEY_PATH=secret/platform/evidence-signing
METRICS_FILE="$METRICS_DIR/swirl_cloud_evidence_pack.prom"
export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"

# node-exporter reads these; Prometheus alerts on a failed run or on no signed
# pack for more than 35 days. The last success survives later failed runs.
write_metrics() {
  local status="$1" now previous_success="" temporary
  now="$(date +%s)"
  if [[ -r "$METRICS_FILE" ]]; then
    previous_success="$(awk '$1 == "swirl_cloud_evidence_pack_last_success_timestamp_seconds" {print $2}' "$METRICS_FILE")"
  fi
  [[ "$status" != 0 ]] || previous_success="$now"
  mkdir -p "$METRICS_DIR"
  temporary="$(mktemp "$METRICS_DIR/.swirl_cloud_evidence_pack.XXXXXX")"
  {
    printf '# HELP swirl_cloud_evidence_pack_last_run_timestamp_seconds Last monthly evidence pack run.\n'
    printf '# TYPE swirl_cloud_evidence_pack_last_run_timestamp_seconds gauge\n'
    printf 'swirl_cloud_evidence_pack_last_run_timestamp_seconds %s\n' "$now"
    printf '# HELP swirl_cloud_evidence_pack_last_run_exit_code Exit code of the last monthly evidence pack run.\n'
    printf '# TYPE swirl_cloud_evidence_pack_last_run_exit_code gauge\n'
    printf 'swirl_cloud_evidence_pack_last_run_exit_code %s\n' "$status"
    if [[ -n "$previous_success" ]]; then
      printf '# HELP swirl_cloud_evidence_pack_last_success_timestamp_seconds Last signed monthly evidence pack.\n'
      printf '# TYPE swirl_cloud_evidence_pack_last_success_timestamp_seconds gauge\n'
      printf 'swirl_cloud_evidence_pack_last_success_timestamp_seconds %s\n' "$previous_success"
    fi
  } > "$temporary"
  chmod 0644 "$temporary"
  mv -f "$temporary" "$METRICS_FILE"
}

work_dir="$(mktemp -d)"
agent_pid=""
# Invoked by the EXIT trap.
# shellcheck disable=SC2329
cleanup() {
  status=$?
  [[ -z "$agent_pid" ]] || kill "$agent_pid" 2>/dev/null || true
  rm -rf -- "$work_dir"
  write_metrics "$status"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

fail() { echo "evidence pack: $*" >&2; exit 1; }

[[ -s "$TOKEN_FILE" ]] || fail "the Vault bootstrap token is missing from $TOKEN_FILE"
[[ -f "$SOURCE_DIR/scripts/compliance-report.py" ]] || fail "no platform source under $SOURCE_DIR; rerun configure-evidence-schedule.sh"
# shellcheck source=scripts/lib/vault-access.sh
source "$VAULT_LIB"
# An outside time-stamping authority, when configured (configure-evidence-schedule.sh --tsa-url).
EVIDENCE_TSA_URL="" EVIDENCE_TSA_CA=""
if [[ -r "$TSA_ENV" ]]; then
  # shellcheck source=/dev/null
  source "$TSA_ENV"
fi
tsa_args=()
[[ -z "$EVIDENCE_TSA_URL" ]] || tsa_args=(--tsa-url "$EVIDENCE_TSA_URL" --tsa-ca "$EVIDENCE_TSA_CA")
# What this run writes is recorded for AIDE's weekly report (scripts/lib/platform-files.sh).
if [[ -r "$PLATFORM_FILES_LIB" ]]; then
  # shellcheck source=scripts/lib/platform-files.sh
  source "$PLATFORM_FILES_LIB"
else
  record_platform_tree() { echo "[WARN] $PLATFORM_FILES_LIB is missing; rerun configure-evidence-schedule.sh" >&2; }
  record_platform_files() { record_platform_tree "$@"; }
fi
vault_pod="$(vault_runtime_pod infra)" || fail 'Vault is not reachable or is sealed'

vault_field() {
  printf '%s\n' "$(< "$TOKEN_FILE")" | kubectl exec -i -n infra "$vault_pod" -- sh -ceu '
    IFS= read -r VAULT_TOKEN
    export VAULT_TOKEN VAULT_ADDR=http://127.0.0.1:8200
    vault kv get -field="$2" "$1"
  ' sh "$KEY_PATH" "$1"
}

vault_field public_key > "$work_dir/evidence.pub" || fail "no signing key at Vault $KEY_PATH; rerun configure-evidence-schedule.sh"
grep -Eq '^ssh-ed25519 [A-Za-z0-9+/=]+' "$work_dir/evidence.pub" || fail "the public key at Vault $KEY_PATH is not an ed25519 key"

eval "$(ssh-agent -s -a "$work_dir/agent.sock")" >/dev/null
agent_pid="$SSH_AGENT_PID"
# The private key goes from Vault to the agent through a pipe only.
vault_field private_key | ssh-add -q - || fail "the private key at Vault $KEY_PATH could not be loaded"

mkdir -p "$EVIDENCE_DIR"
chmod 0700 "$EVIDENCE_DIR"
# The pack covers the month before the run: its status history and its changes.
since="$(date -u -d "$(date -u +%Y-%m-01) -1 month" +%Y-%m-%d)"
HOME="$work_dir" python3 "$SOURCE_DIR/scripts/compliance-report.py" --format json \
  --evidence-pack --output-dir "$EVIDENCE_DIR" --sign-key "$work_dir/evidence.pub" --history-hours 720 \
  --change-log-since "$since" > /dev/null

latest="$(find "$EVIDENCE_DIR" -maxdepth 1 -type f -name '*.tar.gz' -newer "$work_dir/evidence.pub" -printf '%f\n' | sort | tail -1)"
[[ -n "$latest" ]] || fail 'compliance-report.py wrote no evidence pack'
python3 "$SOURCE_DIR/scripts/compliance-report.py" --verify "$EVIDENCE_DIR/$latest" \
  --allowed-signers "$EVIDENCE_DIR/allowed_signers" --signer evidence > /dev/null || fail "$latest does not verify"
pack_files=("$EVIDENCE_DIR/$latest")
if [[ -n "$EVIDENCE_TSA_URL" ]]; then
  # An outside proof of when the pack existed; a pack the TSA did not stamp fails the run.
  python3 "$SOURCE_DIR/scripts/lib/timestamp.py" stamp "$EVIDENCE_DIR/$latest" "${tsa_args[@]}" ||
    fail "the time-stamping authority did not stamp $latest; stamp it with scripts/lib/timestamp.py"
  pack_files+=("$EVIDENCE_DIR/$latest.tsr")
fi
record_platform_files "$EVIDENCE_DIR" "${pack_files[@]}"
echo "Signed evidence pack: $EVIDENCE_DIR/$latest"
