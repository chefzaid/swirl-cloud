#!/usr/bin/env bash
# Guards for scripts/configure-k3s-backups.sh in a fake root, with stub sudo,
# systemctl, kubectl and k3s: local backups install the runners and timers at
# the chosen time and leave the off-node verification off; off-node settings
# are refused when unsafe; S3 and NFS write a root-only backup.env and point
# Longhorn at the encrypting gateway in front of the same storage (the storage's
# keys and the repository password only in the gateway's Secret, Longhorn with
# the gateway's own key), with the excluded caches labelled; no secret
# appears in any command's arguments; an incomplete first archive (exit 3) is a
# warning, any other failure stops the run; an unreachable target fails.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin" FAKE="$STATE/root"
mkdir -p "$BIN" "$STATE/tmp"
REAL_JQ="$(command -v jq)"

cat > "$BIN/sudo" <<'STUB'
#!/usr/bin/env bash
echo "sudo $*" >> "$LOG"
command="$1"; shift; args=(); skip=0
[[ "$command" != env ]] || { while [[ "$1" == *=* ]]; do shift; done; command="$1"; shift; }
for arg in "$@"; do
  if ((skip)); then skip=0; continue; fi
  [[ "$command" == install && ( "$arg" == -o || "$arg" == -g ) ]] && { skip=1; continue; }
  if [[ "$arg" == /* && "$arg" != "$TMPDIR"/* && "$arg" != "$ROOT"/* ]]; then args+=("$FAKE$arg"); else args+=("$arg"); fi
done
case "$command" in
  systemctl|apt-get) exec "$command" "${args[@]}" ;;
  *) exec "$command" "${args[@]}" ;;
esac
STUB
cat > "$BIN/systemctl" <<'STUB'
#!/usr/bin/env bash
echo "systemctl $*" >> "$LOG"
case "$1" in
  start) exit "${BACKUP_EXIT:-0}" ;;
  show) echo "${BACKUP_EXIT:-0}" ;;
esac
STUB
cat > "$BIN/kubectl" <<'STUB'
#!/usr/bin/env bash
echo "kubectl $*" >> "$LOG"
case "$*" in
  "get namespace longhorn-system") [[ "${LONGHORN:-yes}" == yes ]] ;;
  "get backuptargets.longhorn.io default -n longhorn-system") [[ "${LONGHORN:-yes}" == yes ]] ;;
  *"jsonpath={.status.available}"*) printf '%s' "${TARGET_AVAILABLE:-true}" ;;
  "apply -f -") cat >> "$STATE_DIR/applied" ;;
  *"get persistentvolumeclaim gitlab-runner-cache -n gitlab-runners"*) printf 'pvc-cache' ;;
  *"get persistentvolumeclaim"*) exit 1 ;;
  *) exit 0 ;;
esac
STUB
cat > "$BIN/jq" <<STUB
#!/usr/bin/env bash
echo "jq \$*" >> "\$LOG"
exec "$REAL_JQ" "\$@"
STUB
for tool in k3s restic mount.nfs sqlite3 apt-get sleep; do printf '#!/usr/bin/env bash\necho "%s $*" >> "$LOG"\n' "$tool" > "$BIN/$tool"; done
chmod +x "$BIN"/*

SECRET_KEY='s3cr3t-Key/with+chars'
PASSWORD='a restic password; long enough'
run() {
  rm -rf "$FAKE" "$STATE/log" "$STATE/applied"; mkdir -p "$FAKE/usr/local/sbin" "$FAKE/etc/systemd/system"
  env -u BACKUP_S3_SECRET_KEY -u BACKUP_REPOSITORY_PASSWORD PATH="$BIN:$PATH" FAKE="$FAKE" ROOT="$ROOT" LOG="$STATE/log" \
    STATE_DIR="$STATE" TMPDIR="$STATE/tmp" "$@" bash "$ROOT/scripts/configure-k3s-backups.sh" > "$STATE/out" 2>&1
}
calls() { cat "$STATE/log" 2>/dev/null || true; }
s3=(CONFIGURE_OFFSITE_BACKUPS=true BACKUP_STORAGE=s3 BACKUP_S3_ENDPOINT=https://s3.example.com BACKUP_S3_BUCKET=backups
    BACKUP_S3_REGION=eu-west BACKUP_S3_ACCESS_KEY=AKIAEXAMPLE "BACKUP_S3_SECRET_KEY=$SECRET_KEY" "BACKUP_REPOSITORY_PASSWORD=$PASSWORD")

# Local only: the runners and timers, at the chosen time, no off-node verification.
run BACKUP_TIME="06:00 Europe/Paris" || fail "A local setup fails: $(cat "$STATE/out")"
[[ "$(stat -c %a "$FAKE/usr/local/sbin/swirl-cloud-k3s-backup")" == 750 ]] || fail 'The backup runner is not 0750'
grep -Fqx 'OnCalendar=*-*-* 06:00:00 Europe/Paris' "$FAKE/etc/systemd/system/swirl-cloud-k3s-backup.timer" || fail 'The backup time is not applied'
for unit in swirl-cloud-k3s-backup.service swirl-cloud-postgres-dump.timer swirl-cloud-k3s-backup-verify.timer; do
  [[ -f "$FAKE/etc/systemd/system/$unit" ]] || fail "$unit is not installed"
done
[[ ! -e "$FAKE/etc/swirl-cloud/backup.env" ]] || fail 'A local setup wrote off-node settings'
calls | grep -q 'systemctl disable --now swirl-cloud-k3s-backup-verify.timer' || fail 'The verification runs without an off-node copy'
calls | grep -q 'systemctl start swirl-cloud-k3s-backup.service' || fail 'No first backup'
grep -q 'enabled locally' "$STATE/out" || fail 'The local mode is not reported'

# Unsafe settings are refused before anything is installed.
for bad in "BACKUP_TIME=25:00 UTC" "BACKUP_TIME=02:00" "BACKUP_KEEP_LOCAL=false" "RUN_BACKUP_NOW=maybe"; do
  if run "$bad"; then fail "'$bad' is accepted"; fi
  [[ ! -e "$FAKE/usr/local/sbin/swirl-cloud-k3s-backup" ]] || fail "'$bad' installed the runner"
done
for bad in BACKUP_S3_ENDPOINT=http://s3.example.com "BACKUP_REPOSITORY_PASSWORD=short-password" BACKUP_S3_BUCKET= \
           "LONGHORN_BACKUP_CRON=daily" BACKUP_STORAGE=ftp; do
  if run "${s3[@]}" "$bad"; then fail "'$bad' is accepted"; fi
done
for bad in BACKUP_NFS_EXPORT=nas BACKUP_NFS_PATH=backupstore BACKUP_NFS_PATH=/abs; do
  if run "${s3[@]}" BACKUP_STORAGE=nfs BACKUP_NFS_EXPORT=nas.example.com:/export "$bad"; then fail "NFS '$bad' is accepted"; fi
done

# S3: root-only settings, the verification on, Longhorn on the same bucket.
run "${s3[@]}" || fail "An S3 setup fails: $(cat "$STATE/out")"
env_file="$FAKE/etc/swirl-cloud/backup.env"
[[ "$(stat -c %a "$env_file")" == 600 ]] || fail 'backup.env is readable by others'
grep -Fqx 'RESTIC_REPOSITORY=s3:https://s3.example.com/backups/restic' "$env_file" || fail 'Wrong restic repository'
# shellcheck disable=SC1090
( source "$env_file"; [[ "$AWS_SECRET_ACCESS_KEY" == "$SECRET_KEY" && "$RESTIC_PASSWORD" == "$PASSWORD" ]] ) || \
  fail 'backup.env does not read back the secrets exactly'
calls | grep -q 'systemctl enable --now swirl-cloud-k3s-backup-verify.timer' || fail 'The off-node verification is not enabled'
# The root-run backup sources backup.env: an endpoint that holds shell syntax stays text.
crafted='https://s3.example.com/$(touch '"$STATE"'/pwned)'
run "${s3[@]}" "BACKUP_S3_ENDPOINT=$crafted" || fail "A crafted endpoint setup fails: $(cat "$STATE/out")"
# shellcheck disable=SC1090
repository="$(source "$env_file"; printf '%s' "$RESTIC_REPOSITORY")"
[[ ! -e "$STATE/pwned" ]] || fail 'Sourcing backup.env ran a command from the endpoint'
[[ "$repository" == "s3:$crafted/backups/restic" ]] || fail "The endpoint did not read back as text: $repository"
run "${s3[@]}" || fail "An S3 setup fails: $(cat "$STATE/out")"
calls | grep -q '"backupTargetURL":"s3://volumes@us-east-1/","credentialSecret":"swirl-cloud-volume-backup"' || \
  fail 'Longhorn does not back up through the gateway'
gateway="$(jq -c 'select(.kind == "Secret" and .metadata.name == "volume-backup-gateway") | .stringData' "$STATE/applied")"
[[ "$(jq -r .RCLONE_CONFIG_STORAGE_SECRET_ACCESS_KEY <<< "$gateway")" == "$SECRET_KEY" && \
   "$(jq -r .CRYPT_PASSWORD <<< "$gateway")" == "$PASSWORD" ]] || fail 'The gateway lacks the storage key or the repository password'
longhorn="$(jq -c 'select(.kind == "Secret" and .metadata.name == "swirl-cloud-volume-backup") | .stringData' "$STATE/applied")"
[[ "$(jq -r .AWS_ENDPOINTS <<< "$longhorn")" == http://volume-backup-gateway.longhorn-system.svc.cluster.local:8080 && \
   "$(jq -r .AWS_SECRET_ACCESS_KEY <<< "$longhorn")" == "$(jq -r .S3_SECRET_KEY <<< "$gateway")" ]] || \
  fail 'Longhorn does not use the gateway with its own key'
if grep -Fq -e "$PASSWORD" -e "$SECRET_KEY" <<< "$longhorn"; then fail 'Longhorn holds a storage secret'; fi
deployment="$(jq -c 'select(.kind == "List") | .items[] | select(.kind == "Deployment")' "$STATE/applied")"
jq -e '(.spec.template.spec.securityContext | .runAsNonRoot and .runAsUser == 100) and
  (.spec.template.spec.containers[0] | (.image | test("^docker.io/rclone/rclone:[0-9.]+@sha256:[0-9a-f]{64}$"))
  and .securityContext.readOnlyRootFilesystem and (.securityContext.capabilities.drop == ["ALL"])
  and any(.env[]; .name == "RCLONE_CONFIG_SECURE_REMOTE" and .value == "storage:backups/volume-backups"))' <<< "$deployment" >/dev/null || \
  fail "The gateway is not pinned, hardened or pointed at the bucket: $deployment"
jq -e 'select(.kind == "List") | .items[] | select(.kind == "NetworkPolicy") | .spec.ingress == [{"from":[{"podSelector":{}}],"ports":[{"protocol":"TCP","port":8080}]}]' \
  "$STATE/applied" >/dev/null || fail 'The gateway admits more than Longhorn'
calls | grep -q 'kubectl delete secret swirl-cloud-longhorn-backup -n longhorn-system --ignore-not-found' || fail "Longhorn's direct storage key is kept"
calls | grep -q 'kubectl patch settings.longhorn.io backup-concurrent-limit -n longhorn-system --type=merge -p {"value":"8"}' || \
  fail 'Longhorn sends blocks to the gateway two at a time' 
grep -q '"cron": "15 3 \* \* \*"' "$STATE/applied" || fail 'No daily Longhorn backup job'
[[ -x "$FAKE/usr/local/sbin/swirl-cloud-restore-database" && -f "$FAKE/usr/local/lib/swirl-cloud/pg-dump-section.awk" ]] || \
  fail 'The weekly verification has no database restore to run'
jq -e 'select(.kind == "RecurringJob") | .spec.parameters["full-backup-interval"] == "6"' "$STATE/applied" >/dev/null || \
  fail 'Incremental backups never start again from a full one, so deleted data stays in every backup'
calls | grep -q 'kubectl label volumes.longhorn.io pvc-cache -n longhorn-system --overwrite recurring-job-group.longhorn.io/swirl-cloud=enabled recurring-job-group.longhorn.io/default-' || \
  fail 'An excluded cache keeps the daily backup'
! calls | grep -Fq -- "$SECRET_KEY" || fail "A secret is in a command's arguments: $(calls | grep -F -- "$SECRET_KEY" | head -1)"
! calls | grep -Fq -- "$PASSWORD" || fail "The repository password is in a command's arguments"

# NFS: the export in backup.env and as Longhorn's target, soft-mounted.
run "${s3[@]}" BACKUP_STORAGE=nfs BACKUP_NFS_EXPORT=nas.example.com:/export/backup || fail "An NFS setup fails: $(cat "$STATE/out")"
grep -Fqx 'BACKUP_NFS_EXPORT=nas.example.com:/export/backup' "$FAKE/etc/swirl-cloud/backup.env" || fail 'The export is not recorded'
! grep -q RESTIC_REPOSITORY "$FAKE/etc/swirl-cloud/backup.env" || fail 'NFS records a fixed repository'
jq -e 'select(.kind == "List") | .items[] | select(.kind == "PersistentVolume") | .spec.nfs == {"server":"nas.example.com","path":"/export/backup"}
  and (.spec.mountOptions | index("soft") and index("vers=3"))' "$STATE/applied" >/dev/null || fail 'The gateway does not soft-mount the export'
jq -e 'select(.kind == "List") | .items[] | select(.kind == "Deployment") | .spec.template.spec.containers[0].env[]
  | select(.name == "RCLONE_CONFIG_SECURE_REMOTE") | .value == "/backup/swirl-cloud/volume-backups"' "$STATE/applied" >/dev/null || \
  fail 'The encrypted volume backups are not beside the restic repository'

# Longhorn not installed yet: settings written, volume backups left for the rerun.
run "${s3[@]}" LONGHORN=no || fail 'A setup before Longhorn fails'
grep -q 'Rerun this script after Longhorn is installed' "$STATE/out" || fail 'No rerun hint before Longhorn'
# A target Longhorn cannot reach fails the run.
if run "${s3[@]}" TARGET_AVAILABLE=false; then fail 'An unreachable backup target is accepted'; fi
grep -q 'cannot reach backup target s3://volumes@us-east-1/' "$STATE/out" || fail "No message for an unreachable target: $(cat "$STATE/out")"

# The first archive: incomplete (exit 3) warns, any other failure stops.
run BACKUP_EXIT=3 || fail 'An incomplete first archive stops the setup'
grep -q 'recovery archive is incomplete' "$STATE/out" || fail 'No warning for an incomplete archive'
if run BACKUP_EXIT=1; then fail 'A failed first backup is accepted'; fi
run RUN_BACKUP_NOW=false || fail 'Skipping the first backup fails'
! calls | grep -q 'systemctl start swirl-cloud-k3s-backup.service' || fail 'RUN_BACKUP_NOW=false still ran a backup'

printf '[PASS] K3s backup setup\n'
