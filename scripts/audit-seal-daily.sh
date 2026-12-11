#!/bin/bash
# Daily seal of the audit records (TODO §36, tamper-evident store). Installed by
# configure-evidence-schedule.sh as /usr/local/sbin/swirl-cloud-audit-seal and
# run by swirl-cloud-audit-seal.timer on the control plane: it seals yesterday's
# audit indices with scripts/audit-seal.py and checks the whole chain.
#
# The signing key lives in Vault at secret/platform/evidence-signing, outside the
# paths External Secrets may read (owner's decision, 2026-11-29). It is read with
# the bootstrap token straight into a throwaway ssh-agent, so no private key file
# is written; ssh-keygen signs the pack's manifest through that agent.
set -euo pipefail
umask 0077

SOURCE_DIR="${SWIRL_EVIDENCE_SOURCE:-/usr/local/lib/swirl-cloud/source}"
EVIDENCE_DIR="${SWIRL_EVIDENCE_DIR:-/var/lib/swirl-cloud/evidence}"
SEALS_DIR="${SWIRL_AUDIT_SEALS:-/var/lib/swirl-cloud/audit-seals}"
TOKEN_FILE="${SWIRL_VAULT_TOKEN_FILE:-/var/lib/swirl-cloud/vault-bootstrap-token}"
METRICS_DIR="${SWIRL_METRICS_DIR:-/var/lib/node_exporter/textfile_collector}"
VAULT_LIB="${SWIRL_VAULT_LIB:-/usr/local/lib/swirl-cloud/vault-access.sh}"
PLATFORM_FILES_LIB="${SWIRL_PLATFORM_FILES_LIB:-/usr/local/lib/swirl-cloud/platform-files.sh}"
TSA_ENV="${SWIRL_EVIDENCE_TSA_ENV:-/etc/swirl-cloud/evidence-tsa.env}"
KEY_PATH=secret/platform/evidence-signing
METRICS_FILE="$METRICS_DIR/swirl_cloud_audit_seal.prom"
export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"

# node-exporter reads these; Prometheus alerts on a failed run or on no seal for
# more than two days. The last success survives later failed runs.
write_metrics() {
  local status="$1" now previous_success="" temporary
  now="$(date +%s)"
  if [[ -r "$METRICS_FILE" ]]; then
    previous_success="$(awk '$1 == "swirl_cloud_audit_seal_last_success_timestamp_seconds" {print $2}' "$METRICS_FILE")"
  fi
  [[ "$status" != 0 ]] || previous_success="$now"
  mkdir -p "$METRICS_DIR"
  temporary="$(mktemp "$METRICS_DIR/.swirl_cloud_audit_seal.XXXXXX")"
  {
    printf '# HELP swirl_cloud_audit_seal_last_run_timestamp_seconds Last daily audit seal run.\n'
    printf '# TYPE swirl_cloud_audit_seal_last_run_timestamp_seconds gauge\n'
    printf 'swirl_cloud_audit_seal_last_run_timestamp_seconds %s\n' "$now"
    printf '# HELP swirl_cloud_audit_seal_last_run_exit_code Exit code of the last daily audit seal run.\n'
    printf '# TYPE swirl_cloud_audit_seal_last_run_exit_code gauge\n'
    printf 'swirl_cloud_audit_seal_last_run_exit_code %s\n' "$status"
    if [[ -n "$previous_success" ]]; then
      printf '# HELP swirl_cloud_audit_seal_last_success_timestamp_seconds Last signed daily audit seal.\n'
      printf '# TYPE swirl_cloud_audit_seal_last_success_timestamp_seconds gauge\n'
      printf 'swirl_cloud_audit_seal_last_success_timestamp_seconds %s\n' "$previous_success"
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

fail() { echo "audit seal: $*" >&2; exit 1; }

[[ -s "$TOKEN_FILE" ]] || fail "the Vault bootstrap token is missing from $TOKEN_FILE"
[[ -f "$SOURCE_DIR/scripts/audit-seal.py" ]] || fail "no platform source under $SOURCE_DIR; rerun configure-evidence-schedule.sh"
# shellcheck source=scripts/lib/vault-access.sh
source "$VAULT_LIB"
# What this run writes is recorded for AIDE's weekly report (scripts/lib/platform-files.sh).
if [[ -r "$PLATFORM_FILES_LIB" ]]; then
  # shellcheck source=scripts/lib/platform-files.sh
  source "$PLATFORM_FILES_LIB"
else
  record_platform_tree() { echo "[WARN] $PLATFORM_FILES_LIB is missing; rerun configure-evidence-schedule.sh" >&2; }
  record_platform_files() { record_platform_tree "$@"; }
fi
# An outside time-stamping authority, when configured (configure-evidence-schedule.sh --tsa-url).
EVIDENCE_TSA_URL="" EVIDENCE_TSA_CA=""
if [[ -r "$TSA_ENV" ]]; then
  # shellcheck source=/dev/null
  source "$TSA_ENV"
fi
tsa_args=()
[[ -z "$EVIDENCE_TSA_URL" ]] || tsa_args=(--tsa-url "$EVIDENCE_TSA_URL" --tsa-ca "$EVIDENCE_TSA_CA")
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

[[ -r "$EVIDENCE_DIR/allowed_signers" ]] || fail "no $EVIDENCE_DIR/allowed_signers; rerun configure-evidence-schedule.sh"
HOME="$work_dir" python3 "$SOURCE_DIR/scripts/audit-seal.py" seal --sign-key "$work_dir/evidence.pub" --output-dir "$SEALS_DIR" \
  "${tsa_args[@]}"
if [[ -n "$EVIDENCE_TSA_URL" ]]; then
  # A day whose stamp failed (the TSA was down) is stamped now; verify then requires every token.
  python3 "$SOURCE_DIR/scripts/audit-seal.py" stamp --output-dir "$SEALS_DIR" "${tsa_args[@]}" || \
    echo "audit seal: the time-stamping authority did not answer; the next run retries" >&2
  verify_tsa=(--tsa-ca "$EVIDENCE_TSA_CA")
else
  verify_tsa=()
fi
python3 "$SOURCE_DIR/scripts/audit-seal.py" verify --output-dir "$SEALS_DIR" --allowed-signers "$EVIDENCE_DIR/allowed_signers" \
  "${verify_tsa[@]}" \
  || fail "the audit seal chain does not verify"
# Only a chain that verifies is recorded as the platform's own.
record_platform_tree "$SEALS_DIR"
# What the last sealed day holds, per source, for the audit-logging compliance check:
# the records themselves, not only that their shippers run.
python3 - "$SEALS_DIR" "$METRICS_DIR/swirl_cloud_audit_seal_day.prom" <<'PY'
import json, os, sys, tempfile
from datetime import datetime, timezone
from pathlib import Path
seals, target = Path(sys.argv[1]), Path(sys.argv[2])
days = sorted(p for p in seals.iterdir() if p.is_dir() and len(p.name) == 10)
if days:
    manifest = json.loads((days[-1] / "MANIFEST.json").read_text())
    day = datetime.strptime(manifest["day"], "%Y-%m-%d").replace(tzinfo=timezone.utc)
    rows = ["# HELP swirl_cloud_audit_seal_day_timestamp_seconds Start of the last sealed day.",
            "# TYPE swirl_cloud_audit_seal_day_timestamp_seconds gauge",
            f"swirl_cloud_audit_seal_day_timestamp_seconds {int(day.timestamp())}",
            "# HELP swirl_cloud_audit_seal_day_documents Audit records of each source in the last sealed day.",
            "# TYPE swirl_cloud_audit_seal_day_documents gauge"]
    rows += [f'swirl_cloud_audit_seal_day_documents{{source="{name.split(".")[0]}"}} {int(entry["documents"])}'
             for name, entry in sorted(manifest["files"].items())]
    descriptor, temporary = tempfile.mkstemp(prefix=".swirl_cloud_audit_seal_day.", dir=target.parent)
    with os.fdopen(descriptor, "w") as handle:
        handle.write("\n".join(rows) + "\n")
    os.chmod(temporary, 0o644)
    os.replace(temporary, target)
PY
