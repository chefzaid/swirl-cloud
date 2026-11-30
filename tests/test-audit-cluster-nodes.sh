#!/usr/bin/env bash
# Guards for scripts/audit-cluster-nodes.sh, with stub ssh and scp that run the
# "remote" commands here and a stub lynis: each worker gets a transient copy of
# Lynis that is removed afterwards; reports come back private (0600 in a 0700
# directory) and named by worker; a failed audit is reported after retrieving
# what it produced; a worker without passwordless sudo, or a target that could
# inject a command, is refused; workers are discovered from Kubernetes when none
# are given; --skip-control-plane leaves the local audit out.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
if (( EUID != 0 )); then printf '[SKIP] Cluster node audit: needs root for the remote chown\n'; exit 0; fi
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"; rm -rf /tmp/swirl-cloud-lynis.test-*' EXIT
BIN="$STATE/bin"; mkdir -p "$BIN" "$STATE/lynis-data/db"
echo "lynis data" > "$STATE/lynis-data/db/tests.db"

# lynis: writes its log and report where asked, and fails on $FAIL_TARGET.
cat > "$BIN/lynis" <<'STUB'
#!/usr/bin/env bash
echo "lynis ${AUDIT_TARGET:-local} $*" >> "$CALLS"
while (( $# )); do
  case "$1" in --log-file) echo log > "$2"; shift ;; --report-file) echo "hardening_index=70" > "$2"; shift ;; esac
  shift
done
echo "Lynis output"
[[ "${AUDIT_TARGET:-}" != "${FAIL_TARGET:-none}" ]]
STUB
# ssh TARGET COMMAND: run it here as that worker.
cat > "$BIN/ssh" <<'STUB'
#!/usr/bin/env bash
while [[ "$1" == -* ]]; do [[ "$1" == -o || "$1" == -p || "$1" == -i ]] && shift; shift; done
target="$1"; shift
echo "ssh $target $*" >> "$CALLS"
[[ "$*" != "sudo -n true" || "${NO_SUDO:-}" != "$target" ]] || exit 1
[[ "$*" != "id -u" ]] || { echo "${REMOTE_UID:-1000}"; exit 0; }
[[ "$*" != "id -g" ]] || { echo 1000; exit 0; }
command="${*/mktemp -d \/tmp\/swirl-cloud-lynis.XXXXXX/mktemp -d \/tmp\/swirl-cloud-lynis.test-XXXXXX}"
AUDIT_TARGET="$target" exec bash -c "$command"
STUB
cat > "$BIN/scp" <<'STUB'
#!/usr/bin/env bash
while [[ "$1" == -* ]]; do [[ "$1" == -o || "$1" == -P || "$1" == -i ]] && shift; shift; done
echo "scp $*" >> "$CALLS"
exec cp "${1#*:}" "${2#*:}"
STUB
printf '#!/usr/bin/env bash\n[[ "$1" == -n || "$1" == -v ]] && shift\n[[ $# -gt 0 ]] || exit 0\nexec "$@"\n' > "$BIN/sudo"
printf '#!/usr/bin/env bash\necho "kubectl $*" >> "$CALLS"\nprintf "10.0.0.21\\n10.0.0.22\\n"\n' > "$BIN/kubectl"
printf '#!/usr/bin/env bash\necho cp1\n' > "$BIN/hostname"
chmod +x "$BIN"/*

run() {
  rm -rf "$STATE/reports" "$STATE/calls"
  env PATH="$BIN:$PATH" CALLS="$STATE/calls" LYNIS_DATA_DIR="$STATE/lynis-data" "$@" \
    bash "$ROOT/scripts/audit-cluster-nodes.sh" --report-dir "$STATE/reports" --non-interactive "${options[@]}" > "$STATE/out" 2>&1
}
reports() { find "$STATE/reports" -mindepth 2 -type f -printf '%f %m\n' | sort; }

options=(--targets "ubuntu@10.0.0.11, 10.0.0.12" --ssh-user admin)
run || fail "An audit fails: $(cat "$STATE/out")"
expected=$'10.0.0.11-report.dat 600\n10.0.0.11.log 600\n10.0.0.11.txt 600\n10.0.0.12-report.dat 600\n10.0.0.12.log 600\n10.0.0.12.txt 600\ncp1-report.dat 600\ncp1.log 600\ncp1.txt 600'
[[ "$(reports)" == "$expected" ]] || fail "Unexpected reports: $(reports)"
[[ "$(find "$STATE/reports" -mindepth 1 -maxdepth 1 -type d -printf '%m')" == 700 ]] || fail 'The report directory is not private'
grep -q '^ssh admin@10.0.0.12 ' "$STATE/calls" || fail 'A bare host does not get the default user'
grep -q '^ssh ubuntu@10.0.0.11 ' "$STATE/calls" || fail 'An explicit user is replaced'
grep -q '^lynis ubuntu@10.0.0.11 audit system --usecwd' "$STATE/calls" || fail 'The worker did not run the copied Lynis'
[[ -z "$(find /tmp -maxdepth 1 -name 'swirl-cloud-lynis.test-*')" ]] || fail 'A worker keeps its Lynis copy'
grep -q 'lynis data' "$(find "$STATE/reports" -name 'cp1.txt')" 2>/dev/null && fail 'Lynis data leaked into a report'

# A failed audit: its reports are still retrieved, then the run fails.
if run FAIL_TARGET=admin@10.0.0.12; then fail 'A failed worker audit is reported as a success'; fi
grep -q 'Lynis returned a failure for admin@10.0.0.12' "$STATE/out" || fail "No warning for the failed worker: $(cat "$STATE/out")"
[[ "$(reports | grep -c '^10.0.0.12')" == 3 ]] || fail 'The failed worker reports were not retrieved'
[[ -z "$(find /tmp -maxdepth 1 -name 'swirl-cloud-lynis.test-*')" ]] || fail 'A failed worker keeps its Lynis copy'

# No passwordless sudo on a worker: refused before anything is copied there.
if run NO_SUDO=admin@10.0.0.12; then fail 'A worker without passwordless sudo is accepted'; fi
grep -q 'Passwordless sudo is required on admin@10.0.0.12' "$STATE/out" || fail "No message for missing sudo: $(cat "$STATE/out")"
! grep -q 'scp .*10.0.0.12' "$STATE/calls" || fail 'Lynis was copied to a worker that cannot run it'

# A target that could carry a command is refused before connecting.
options=(--targets 'admin@10.0.0.11;touch /tmp/pwned')
if run; then fail 'An injected target is accepted'; fi
grep -q 'Invalid SSH target' "$STATE/out" || fail "No message for an invalid target: $(cat "$STATE/out")"
! grep -q '^ssh ' "$STATE/calls" || fail 'An invalid target was contacted'

# Discovery from Kubernetes, and workers only.
options=(--skip-control-plane --ssh-user ops)
run || fail "Discovery fails: $(cat "$STATE/out")"
grep -q '^kubectl get nodes' "$STATE/calls" || fail 'Workers were not discovered'
for worker in 10.0.0.21 10.0.0.22; do
  grep -q "^ssh ops@$worker " "$STATE/calls" || fail "Discovered worker $worker was not audited"
done
! grep -q '^lynis local' "$STATE/calls" || fail '--skip-control-plane still audited the control plane'

for bad in "--ssh-port 0" "--ssh-port x" "--identity-file /missing" "--other"; do
  # shellcheck disable=SC2206
  options=($bad)
  if run; then fail "'$bad' is accepted"; fi
done

printf '[PASS] Cluster node audit\n'
