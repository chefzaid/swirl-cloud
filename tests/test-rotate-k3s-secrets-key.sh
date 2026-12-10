#!/usr/bin/env bash
# Guards for scripts/rotate-k3s-secrets-key.sh on one control plane, with stub
# sudo, k3s, systemctl, kubectl and date: nothing changes without --yes; a
# disabled encryption, a rotation under way or servers with different keys are
# refused; the backup runs before the rotation and a failed backup stops it; the
# script waits for re-encryption, never restarts a single server, and stops
# without a restart when re-encryption does not finish; with several control
# planes, every SSH account is checked before anything changes.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin"; mkdir -p "$BIN"

cat > "$BIN/sudo" <<'STUB'
#!/usr/bin/env bash
exec "$@"
STUB
# k3s: the status moves from reencrypt_active to reencrypt_finished after
# $FINISH_AFTER status reads once keys were rotated.
cat > "$BIN/k3s" <<'STUB'
#!/usr/bin/env bash
echo "k3s $*" >> "$CALLS"
case "$*" in
  "secrets-encrypt status")
    stage="$INITIAL_STAGE"
    if [[ -f "$FIXTURE/rotated" ]]; then
      reads=$(( $(cat "$FIXTURE/reads" 2>/dev/null || echo 0) + 1 )); echo "$reads" > "$FIXTURE/reads"
      stage=reencrypt_active; (( reads < FINISH_AFTER )) || stage=reencrypt_finished
    fi
    printf 'Encryption Status: %s\nCurrent Rotation Stage: %s\n' "$ENCRYPTION" "$stage"
    [[ -z "$HASHES" ]] || printf 'Server Encryption Hashes: %s\n' "$HASHES" ;;
  "secrets-encrypt rotate-keys") touch "$FIXTURE/rotated" ;;
esac
STUB
cat > "$BIN/systemctl" <<'STUB'
#!/usr/bin/env bash
echo "systemctl $*" >> "$CALLS"
case "$1" in
  cat) [[ "$BACKUP_UNIT" == present ]] ;;
  start) [[ "$BACKUP_RESULT" == ok ]] ;;
esac
STUB
cat > "$BIN/kubectl" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *"get configmap"*) exit 0 ;;
  *" apply "*) cat > "$FIXTURE/duty.json" ;;
  *) if [[ -n "${MULTI:-}" ]]; then
       cp() { printf '{"metadata":{"name":"%s","uid":"u-%s","labels":{"node-role.kubernetes.io/control-plane":"true"},"annotations":%s},"status":{"addresses":[{"type":"InternalIP","address":"%s"}]}}' "$1" "$1" "$3" "$2"; }
       printf '{"items":[%s,%s,%s]}' "$(cp cp1 10.0.0.1 '{}')" "$(cp cp2 10.0.0.2 '{}')" "$(cp cp3 10.0.0.3 "${CP3_ANNOTATIONS:-{\}}")"
     else
       printf '%s' '{"items":[{"metadata":{"name":"cp1","uid":"u1","labels":{"node-role.kubernetes.io/control-plane":"true"}}}]}'
     fi ;;
esac
STUB
# date +%s advances 30 s a call, so a timeout is reached without waiting.
cat > "$BIN/date" <<'STUB'
#!/usr/bin/env bash
if [[ "$*" == +%s || "$*" == "-u +%s" ]]; then
  now=$(( $(cat "$FIXTURE/clock" 2>/dev/null || echo 1000) + 30 )); echo "$now" > "$FIXTURE/clock"; echo "$now"
else
  exec /bin/date "$@"
fi
STUB
printf '#!/usr/bin/env bash\necho "2: eno2    inet 10.0.0.1/24 scope global eno2"\n' > "$BIN/ip"
# The duty's journal copy (scripts/lib/duties.py) goes to a file, not the host journal.
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >> "$FIXTURE/journal"\n' > "$BIN/logger"
chmod +x "$BIN"/*

run() {
  rm -rf "$STATE/fixture" "$STATE/calls"; mkdir -p "$STATE/fixture"
  env PATH="$BIN:$PATH" CALLS="$STATE/calls" FIXTURE="$STATE/fixture" SWIRL_STATE_DIR="$STATE/fixture/state" SWIRL_POLL_SECONDS=0 \
    ENCRYPTION="${ENCRYPTION:-Enabled}" INITIAL_STAGE="${INITIAL_STAGE:-reencrypt_finished}" HASHES="${HASHES:-}" \
    FINISH_AFTER="${FINISH_AFTER:-3}" BACKUP_UNIT="${BACKUP_UNIT:-present}" BACKUP_RESULT="${BACKUP_RESULT:-ok}" \
    bash "$ROOT/scripts/rotate-k3s-secrets-key.sh" "$@" > "$STATE/out" 2>&1
}
calls() { cat "$STATE/calls" 2>/dev/null || true; }
rotated() { calls | grep -q '^k3s secrets-encrypt rotate-keys$'; }

run || fail "The plan fails: $(cat "$STATE/out")"
grep -q 'Nothing changed' "$STATE/out" || fail 'No plan without --yes'
! rotated || fail 'Rotated without --yes'
calls | grep -q '^systemctl start' && fail 'A backup ran without --yes'

for case in "ENCRYPTION=Disabled:not enabled" "INITIAL_STAGE=prepare:under way" "INITIAL_STAGE=reencrypt_active:under way" \
            "HASHES=hash does not match:same encryption keys"; do
  setting="${case%%:*}"; says="${case#*:}"
  if env "$setting" bash -c "$(declare -f run calls); $(declare -p ROOT BIN STATE); run --yes"; then fail "$setting is accepted"; fi
  grep -q "$says" "$STATE/out" || fail "$setting: unexpected message: $(cat "$STATE/out")"
  ! rotated || fail "$setting: rotated anyway"
done

HASHES="All hashes match" run --yes || fail "A rotation fails: $(cat "$STATE/out")"
order="$(calls | grep -n -E '^(systemctl start swirl-cloud-k3s-backup.service|k3s secrets-encrypt rotate-keys)$' | cut -d: -f2-)"
[[ "$order" == $'systemctl start swirl-cloud-k3s-backup.service\nk3s secrets-encrypt rotate-keys' ]] || fail "Backup and rotation out of order: $order"
(( $(calls | grep -c '^k3s secrets-encrypt status$') >= 4 )) || fail 'The rotation did not wait for re-encryption'
calls | grep -q 'restart' && fail 'A single server was restarted'
[[ "$(cat "$STATE/fixture/state/key-rotations/k3s-secrets-encryption")" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$ ]] || fail 'The rotation date is not recorded'
grep -q 'export-recovery-kit.sh' "$STATE/out" || fail 'No reminder to export a new recovery kit'
grep -q -- '--tag swirl-cloud-duty --priority auth.notice -- {"by": .*"duty": "cluster-key-rotation"' "$STATE/fixture/journal" ||
  fail 'The rotation is not written to the host journal'
jq -e '.data.completions | fromjson | .["cluster-key-rotation"].note == "K3s secrets-encryption key rotated"' "$STATE/fixture/duty.json" >/dev/null || \
  fail 'The rotation is not recorded in the control calendar'

if BACKUP_RESULT=failed run --yes; then fail 'A failed backup is accepted'; fi
! rotated || fail 'Rotated after a failed backup'
if BACKUP_UNIT=missing run --yes; then fail 'A missing backup unit is accepted'; fi
! rotated || fail 'Rotated without a backup unit'
BACKUP_UNIT=missing run --yes --skip-backup || fail "--skip-backup fails: $(cat "$STATE/out")"
rotated || fail '--skip-backup did not rotate'

if FINISH_AFTER=1000 run --yes --timeout 60; then fail 'An unfinished re-encryption is reported as done'; fi
grep -q 'do not restart K3s' "$STATE/out" || fail "No warning on an unfinished re-encryption: $(cat "$STATE/out")"
[[ ! -e "$STATE/fixture/state/key-rotations/k3s-secrets-encryption" && ! -e "$STATE/fixture/duty.json" ]] || fail 'An unfinished rotation is recorded'

# Three control planes: every SSH account is checked before the keys change,
# since a rotation that stops before every server restarts leaves them apart.
multi=(--yes --node-network-cidr 10.0.0.0/24 --control-plane-ip 10.0.0.1)
if MULTI=1 run "${multi[@]}" --ssh-user 'ops admin'; then fail 'An invalid SSH account is accepted'; fi
grep -q 'Invalid SSH account for control plane cp2' "$STATE/out" || fail "No message for the SSH account: $(cat "$STATE/out")"
! rotated || fail 'Rotated before checking the SSH accounts'
calls | grep -q '^systemctl start' && fail 'A backup ran before checking the SSH accounts'
if MULTI=1 CP3_ANNOTATIONS='{"node.swirl-cloud.io/ssh-user":"bad user"}' run "${multi[@]}" --ssh-user ops; then
  fail 'An invalid recorded SSH account is accepted'
fi
grep -q 'Invalid SSH account for control plane cp3' "$STATE/out" || fail "No message for the recorded account: $(cat "$STATE/out")"
! rotated || fail 'Rotated before checking a recorded SSH account'

for bad in "--timeout 10" "--timeout x" "--other"; do
  # shellcheck disable=SC2086
  if run $bad; then fail "'$bad' is accepted"; fi
done

printf '[PASS] K3s secrets-encryption key rotation\n'
