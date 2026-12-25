#!/bin/bash
# Monthly signed evidence pack (TODO §36). Installed by
# configure-evidence-schedule.sh as /usr/local/sbin/swirl-cloud-evidence-pack
# and run by swirl-cloud-evidence-pack.timer on the control plane.
set -euo pipefail
umask 0077

RUNNER_LIB="${SWIRL_EVIDENCE_RUNNER_LIB:-/usr/local/lib/swirl-cloud/evidence-runner.sh}"
[[ -r "$RUNNER_LIB" ]] || RUNNER_LIB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/evidence-runner.sh"
# shellcheck source=lib/evidence-runner.sh
source "$RUNNER_LIB"

evidence_runner_setup "evidence pack" "swirl_cloud_evidence_pack" \
  "Last monthly evidence pack run." \
  "Exit code of the last monthly evidence pack run." \
  "Last signed monthly evidence pack." \
  "scripts/compliance-report.py"
evidence_runner_load_signing_key

mkdir -p "$EVIDENCE_DIR"
chmod 0700 "$EVIDENCE_DIR"
# The pack covers the month before the run: its status history and its changes.
since="$(date -u -d "$(date -u +%Y-%m-01) -1 month" +%Y-%m-%d)"
secure_defaults_args=(--secure-defaults)
DECISIONS_FILE="${SWIRL_SECURE_DEFAULTS_DECISIONS:-/etc/swirl-cloud/secure-defaults-decisions.yaml}"
if [[ -r "$DECISIONS_FILE" ]]; then
  secure_defaults_args+=(--secure-defaults-decisions "$DECISIONS_FILE")
fi
HOME="$work_dir" python3 "$SOURCE_DIR/scripts/compliance-report.py" --format json \
  --evidence-pack --output-dir "$EVIDENCE_DIR" --sign-key "$work_dir/evidence.pub" --history-hours 720 \
  --change-log-since "$since" --proof-on-demand "${secure_defaults_args[@]}" > /dev/null

latest="$(find "$EVIDENCE_DIR" -maxdepth 1 -type f -name '*.tar.gz' -newer "$work_dir/evidence.pub" -printf '%f\n' | sort | tail -1)"
[[ -n "$latest" ]] || evidence_fail 'compliance-report.py wrote no evidence pack'
python3 "$SOURCE_DIR/scripts/compliance-report.py" --verify "$EVIDENCE_DIR/$latest" \
  --allowed-signers "$EVIDENCE_DIR/allowed_signers" --signer evidence > /dev/null || evidence_fail "$latest does not verify"
pack_files=("$EVIDENCE_DIR/$latest")
if [[ -n "$EVIDENCE_TSA_URL" ]]; then
  # An outside proof of when the pack existed; a pack the TSA did not stamp fails the run.
  python3 "$SOURCE_DIR/scripts/lib/timestamp.py" stamp "$EVIDENCE_DIR/$latest" "${tsa_args[@]}" ||
    evidence_fail "the time-stamping authority did not stamp $latest; stamp it with scripts/lib/timestamp.py"
  pack_files+=("$EVIDENCE_DIR/$latest.tsr")
fi
record_platform_files "$EVIDENCE_DIR" "${pack_files[@]}"
echo "Signed evidence pack: $EVIDENCE_DIR/$latest"
