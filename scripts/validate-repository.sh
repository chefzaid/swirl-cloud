#!/usr/bin/env bash
# One offline deployment gate; --live adds API dry-runs in the active context.
set -euo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIVE=false
while (( $# )); do
    case "$1" in
        --live) LIVE=true ;;
        -h|--help)
            printf 'Usage: scripts/validate-repository.sh [--live]\n\nValidate deployment inputs, rendering and recovery safeguards.\n--live also uses Kubernetes server-side dry-run; it does not install resources.\n'
            exit 0 ;;
        *) printf 'Unknown option: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift
done
cd "$ROOT"
for command in git shellcheck python3 helm promtool ansible-playbook node jq sqlite3 flock openssl; do
    command -v "$command" >/dev/null || { printf 'Required validation tool is missing: %s\n' "$command" >&2; exit 1; }
done
python3 -c 'import yaml' || { printf 'Python PyYAML is required.\n' >&2; exit 1; }
WORK="$(mktemp -d /tmp/swirl-cloud-validation.XXXXXX)"
trap 'rm -rf -- "$WORK"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

mapfile -d '' -t candidates < <(git ls-files -z --cached --others --exclude-standard | LC_ALL=C sort -zu)
source_files=()
shell_scripts=()
for path in "${candidates[@]}"; do
    [[ -f "$path" ]] || continue
    source_files+=("$path")
    if [[ "$path" == *.sh ]]; then
        first_line="$(head -n 1 "$path")"
        if [[ "$first_line" == "#!/bin/sh"* || "$first_line" == "#!/usr/bin/env sh"* ]]; then
            sh -n "$path"
        else
            bash -n "$path"
        fi
        shell_scripts+=("$path")
    fi
done
printf '[PASS] Shell syntax\n'
shellcheck -x "${shell_scripts[@]}"
printf '[PASS] ShellCheck\n'

python3 scripts/validate-manifests.py --output "$WORK/rendered"
for playbook in ansible/*.yml; do
    ansible-playbook -i ansible/inventory --syntax-check "$playbook" > "$WORK/ansible.log" 2>&1 || {
        cat "$WORK/ansible.log" >&2
        exit 1
    }
done
printf '[PASS] Ansible playbook syntax\n'
python3 scripts/release.py notices > "$WORK/THIRD_PARTY_NOTICES"
printf '[PASS] Third-party licence register covers the SBOM\n'
python3 scripts/release.py vex > "$WORK/vex.openvex.json"
printf '[PASS] Vulnerability exceptions name images the release ships\n'

# Auto-discover and run every deployment, recovery and release safety suite in
# tests/ (parallelized by VALIDATION_JOBS, reporting in deterministic order).
# Block real sudo and kubectl so offline tests run on a control plane can never
# touch host state or live cluster objects (e.g. swirl-cloud-duties).
mkdir -p "$WORK/no-host"
cat > "$WORK/no-host/sudo" <<'SHIM'
#!/usr/bin/env bash
printf '[FAIL] Offline safety test invoked real sudo without stubbing it: sudo %s\n' "$*" >&2
exit 126
SHIM
cat > "$WORK/no-host/kubectl" <<'SHIM'
#!/usr/bin/env bash
printf '[FAIL] Offline safety test invoked real kubectl without stubbing it: kubectl %s\n' "$*" >&2
exit 126
SHIM
chmod 0755 "$WORK/no-host/sudo" "$WORK/no-host/kubectl"
SWIRL_DISABLE_LIVE_K8S=1 PATH="$WORK/no-host:$PATH" python3 - <<'PY'
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import subprocess
import sys

jobs_raw = os.environ.get("VALIDATION_JOBS") or "1"
if not re.fullmatch(r"[1-9]\d*", jobs_raw, re.ASCII):
    raise SystemExit(f"VALIDATION_JOBS must be a positive integer, not {jobs_raw!r}")
jobs = int(jobs_raw)

tests_dir = Path("tests")
suites = [
    *[(p, ["bash", str(p)]) for p in sorted(tests_dir.glob("test-*.sh"))],
    *[(p, [sys.executable, str(p)]) for p in sorted(tests_dir.glob("test-*.py"))],
]
if not suites:
    raise SystemExit("No safety suites found under tests/")

def run_suite(item):
    path, command = item
    result = subprocess.run(command, capture_output=True, text=True)
    return path, result.returncode, result.stdout, result.stderr

if jobs == 1:
    results = [run_suite(item) for item in suites]
else:
    with ThreadPoolExecutor(max_workers=min(jobs, len(suites))) as pool:
        results = list(pool.map(run_suite, suites))

failed = []
for path, code, stdout, stderr in results:
    if code != 0:
        failed.append((path, code, stdout, stderr))
if failed:
    for path, code, stdout, stderr in failed:
        sys.stderr.write(f"\n[FAIL] {path} (exit {code})\n")
        if stdout:
            sys.stderr.write(stdout)
        if stderr:
            sys.stderr.write(stderr)
    raise SystemExit(1)
print(f"[PASS] Deployment, recovery and release safety suites ({len(suites)} suites)", flush=True)
PY

if [[ "$LIVE" == true ]]; then
    command -v kubectl >/dev/null || { printf 'kubectl is required for --live.\n' >&2; exit 1; }
    kubectl cluster-info >/dev/null
    live_namespaces="$(kubectl get namespaces -o jsonpath='{.items[*].metadata.name}')"
    live_api_versions="$(kubectl api-versions | tr '\n' ' ')"
    kubectl get pvc -A -o json > "$WORK/live-pvcs.json"
    skipped_total=0
    for manifest in "$WORK"/rendered/*.yaml; do
        # Count, not validate, what this cluster cannot hold yet: objects in a
        # namespace the profile declares or in cnpg-system, CloudNativePG
        # resources before HA activation installs the operator, and existing
        # PVCs whose live capacity exceeds a smaller synthetic profile (PVC
        # shrink is forbidden by Kubernetes). Anything else fails.
        # Objects carrying ServerSideApply=true (too large for the client-side
        # last-applied-configuration annotation) are dry-run with --server-side.
        skipped="$(python3 - "$manifest" "$manifest.live" "$manifest.live.ssa" "$live_namespaces" "$live_api_versions" "$WORK/live-pvcs.json" <<'PY'
import json, re, sys, yaml
source, target, target_ssa = sys.argv[1], sys.argv[2], sys.argv[3]
live, served = set(sys.argv[4].split()), set(sys.argv[5].split())
with open(sys.argv[6]) as fh:
    live_pvcs = json.load(fh).get("items", [])

UNITS = {
    "": 1,
    "Ki": 1024, "Mi": 1024**2, "Gi": 1024**3, "Ti": 1024**4, "Pi": 1024**5,
    "K": 1000, "M": 1000**2, "G": 1000**3, "T": 1000**4, "P": 1000**5,
}
def parse_qty(raw):
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([A-Za-z]*)", str(raw or "").strip())
    return int(float(m.group(1)) * UNITS[m.group(2)]) if m and m.group(2) in UNITS else None

live_pvc_bytes = {}
for item in live_pvcs:
    meta = item.get("metadata") or {}
    cap = parse_qty(((item.get("status") or {}).get("capacity") or {}).get("storage"))
    if meta.get("namespace") and meta.get("name") and cap is not None:
        live_pvc_bytes[(meta["namespace"], meta["name"])] = cap

with open(source) as src:
    documents = [d for d in yaml.safe_load_all(src) if d]
declared = {d["metadata"]["name"] for d in documents if d.get("kind") == "Namespace"}
pending = (declared | {"cnpg-system"}) - live
activation_groups = {"postgresql.cnpg.io"}

def shrinks_live_pvc(doc):
    if doc.get("kind") != "PersistentVolumeClaim":
        return False
    meta = doc.get("metadata") or {}
    key = (meta.get("namespace"), meta.get("name"))
    live_cap = live_pvc_bytes.get(key)
    req = parse_qty((((doc.get("spec") or {}).get("resources") or {}).get("requests") or {}).get("storage"))
    return live_cap is not None and req is not None and req < live_cap

kept = [d for d in documents
        if d.get("metadata", {}).get("namespace") not in pending
        and not (d.get("apiVersion", "").split("/")[0] in activation_groups and d.get("apiVersion") not in served)
        and not shrinks_live_pvc(d)]
ssa, client = [], []
for d in kept:
    opts = ((d.get("metadata") or {}).get("annotations") or {}).get("argocd.argoproj.io/sync-options", "")
    if any(opt.strip() == "ServerSideApply=true" for opt in str(opts).split(",")):
        ssa.append(d)
    else:
        client.append(d)
with open(target, "w") as dst:
    yaml.safe_dump_all(client, dst, sort_keys=False)
with open(target_ssa, "w") as dst:
    yaml.safe_dump_all(ssa, dst, sort_keys=False)
print(len(documents) - len(kept))
PY
)"
        [[ ! -s "$manifest.live" ]] || kubectl apply --dry-run=server -f "$manifest.live" >/dev/null
        [[ ! -s "$manifest.live.ssa" ]] || kubectl apply --server-side --force-conflicts --dry-run=server -f "$manifest.live.ssa" >/dev/null
        skipped_total=$((skipped_total + skipped))
    done
    printf '[PASS] Kubernetes server-side dry-runs (%d objects that need namespaces, CloudNativePG APIs, or smaller PVC capacities than this cluster were not validated)\n' "$skipped_total"
fi

git diff --check
if grep -IEq '((cfat|cfut)_[[:alnum:]]{20,}|tskey-(api|auth)-[[:alnum:]_-]{20,}|gh[pousr]_[[:alnum:]_]{36,}|github_pat_[[:alnum:]_]{40,}|gl(pat|rt|dt)-[[:alnum:]_-]{20,}|hv[sb]\.[[:alnum:]_-]{24,}|AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----)' -- "${source_files[@]}"; then
    printf 'Recognizable token or private key found in repository sources.\n' >&2
    exit 1
fi
printf '[PASS] Patch whitespace and recognizable credential scan\nValidation passed.\n'
