#!/bin/bash
# Daily seal of the audit records (TODO §36, tamper-evident store). Installed by
# configure-evidence-schedule.sh as /usr/local/sbin/swirl-cloud-audit-seal and
# run by swirl-cloud-audit-seal.timer on the control plane: it seals yesterday's
# audit indices with scripts/audit-seal.py and checks the whole chain.
set -euo pipefail
umask 0077

SEALS_DIR="${SWIRL_AUDIT_SEALS:-/var/lib/swirl-cloud/audit-seals}"
RUNNER_LIB="${SWIRL_EVIDENCE_RUNNER_LIB:-/usr/local/lib/swirl-cloud/evidence-runner.sh}"
[[ -r "$RUNNER_LIB" ]] || RUNNER_LIB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/evidence-runner.sh"
# shellcheck source=lib/evidence-runner.sh
source "$RUNNER_LIB"

evidence_runner_setup "audit seal" "swirl_cloud_audit_seal" \
  "Last daily audit seal run." \
  "Exit code of the last daily audit seal run." \
  "Last signed daily audit seal." \
  "scripts/audit-seal.py"
evidence_runner_load_signing_key

[[ -r "$EVIDENCE_DIR/allowed_signers" ]] || evidence_fail "no $EVIDENCE_DIR/allowed_signers; rerun configure-evidence-schedule.sh"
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
  || evidence_fail "the audit seal chain does not verify"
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
    if target.is_symlink():
        raise SystemExit(f"Refusing to write audit seal metrics through symlink: {target}")
    descriptor, temporary = tempfile.mkstemp(prefix=".swirl_cloud_audit_seal_day.", dir=target.parent)
    try:
        with os.fdopen(descriptor, "w") as handle:
            handle.write("\n".join(rows) + "\n")
        os.chmod(temporary, 0o644)
        os.replace(temporary, target)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise
PY
