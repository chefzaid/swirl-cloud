#!/bin/bash
# Weekly check that the off-node restic copy reads back: restic check on a
# rotating data subset, then stream the newest archive and verify its SHA-256
# and tar.gz, then restore one platform database (each week the next one) from
# the newest six-hourly dump beside the live one, compare and drop it
# (swirl-cloud-restore-database --check). The plaintext never touches the disk.
set -euo pipefail
set +x

[[ "$EUID" -eq 0 ]] || { echo "Run this verification as root." >&2; exit 1; }
BACKUP_ENVIRONMENT_FILE="${BACKUP_ENVIRONMENT_FILE:-/etc/swirl-cloud/backup.env}"
if [[ -r "$BACKUP_ENVIRONMENT_FILE" ]]; then
  # Root-owned, with shell-escaped values; restic reads its repository and
  # credentials from the environment.
  set -a
  # shellcheck disable=SC1090
  source "$BACKUP_ENVIRONMENT_FILE"
  set +a
fi

# Each weekly run reads one of VERIFY_DATA_SUBSETS parts of the pack data.
VERIFY_DATA_SUBSETS="${VERIFY_DATA_SUBSETS:-4}"
VERIFY_LOCK_WAIT_SECONDS="${VERIFY_LOCK_WAIT_SECONDS:-3600}"
[[ "$VERIFY_DATA_SUBSETS" =~ ^[1-9][0-9]*$ ]] || { echo "VERIFY_DATA_SUBSETS must be a positive integer." >&2; exit 1; }
[[ "$VERIFY_LOCK_WAIT_SECONDS" =~ ^[0-9]+$ ]] || { echo "VERIFY_LOCK_WAIT_SECONDS must be a whole number of seconds." >&2; exit 1; }

# NFS storage is mounted only while the run uses it, in the unit's own mount
# namespace, and restic writes to it as a local repository. Version 3 without
# locking, as such exports offer; a soft mount fails the run instead of hanging
# it while the storage is unreachable.
OFFSITE_MOUNT="${OFFSITE_MOUNT:-${RUNTIME_DIRECTORY:-/run/swirl-cloud-k3s-backup-verify}/offsite}"
[[ -z "${BACKUP_NFS_EXPORT:-}" ]] || export RESTIC_REPOSITORY="$OFFSITE_MOUNT/${BACKUP_NFS_PATH:-swirl-cloud}/restic"
offsite_mounted=false
offsite_mount() {
  [[ -n "${BACKUP_NFS_EXPORT:-}" && "$offsite_mounted" == false ]] || return 0
  install -d -m 0700 "$OFFSITE_MOUNT"
  mount -t nfs -o vers=3,nolock,soft,timeo=600,retrans=5 "$BACKUP_NFS_EXPORT" "$OFFSITE_MOUNT"
  offsite_mounted=true
  install -d -m 0700 "$(dirname "$RESTIC_REPOSITORY")"
}
offsite_unmount() {
  [[ "$offsite_mounted" == false ]] || umount "$OFFSITE_MOUNT" || true
  offsite_mounted=false
}

if [[ -z "${RESTIC_REPOSITORY:-}" ]]; then
  echo "No off-node restic repository is configured; nothing to verify."
  exit 0
fi
command -v restic >/dev/null || { echo "restic is required to verify off-node backups." >&2; exit 1; }
command -v jq >/dev/null || { echo "jq is required." >&2; exit 1; }

# Shared with the backup. Wait instead of skipping, which would be recorded as
# a success; root-only so no other user can hold it.
umask 077
exec 9>/run/lock/swirl-cloud-k3s-backup.lock
flock -w "$VERIFY_LOCK_WAIT_SECONDS" 9 || {
  echo "The backup lock is still held after $VERIFY_LOCK_WAIT_SECONDS seconds; nothing was verified." >&2
  exit 1
}
digest_file=""
cleanup_verify() {
  [[ -z "$digest_file" ]] || rm -f -- "$digest_file"
  offsite_unmount
}
trap cleanup_verify EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
offsite_mount

# Whole UTC weeks (Monday-Sunday) since the epoch: unlike ISO weeks this never
# repeats a subset after week 53, and a rerun reads the same subset.
week="$(( ($(date -u +%s) / 86400 + 3) / 7 ))"
subset="$(( week % VERIFY_DATA_SUBSETS + 1 ))/$VERIFY_DATA_SUBSETS"
restic check --read-data-subset "$subset" || {
  echo "restic check of the off-node repository failed (data subset $subset)." >&2
  exit 1
}

# Names carry the UTC creation time, so the greatest name is the newest archive.
newest="$(restic snapshots --tag swirl-cloud-k3s --json | jq -c '
  [.[] | .id as $id | .paths[]
   | select(test("^/.+/k3s-[0-9]{8}T[0-9]{6}Z\\.tar\\.gz$"))
   | {id: $id, path: ., name: (split("/") | last)}]
  | max_by(.name)')"
[[ "$newest" != null ]] || { echo "The off-node repository holds no K3s recovery archive." >&2; exit 1; }
snapshot_id="$(jq -r .id <<< "$newest")"
archive="$(jq -r .path <<< "$newest")"
source_label="$archive from off-node snapshot ${snapshot_id:0:8}"

recorded_digest="$(restic dump "$snapshot_id" "$archive.sha256" | awk 'NR == 1 { print $1 }')" || recorded_digest=""
[[ "$recorded_digest" =~ ^[0-9a-f]{64}$ ]] || { echo "$source_label has no readable SHA-256 record." >&2; exit 1; }

# One stream: tee feeds the digest while tar lists the archive, which also
# checks the gzip CRC and that RESTORE.txt is present.
digest_file="$(mktemp)"
exec 3> >(sha256sum | awk '{ print $1 }' > "$digest_file")
digest_pid=$!
readable=true
restic dump "$snapshot_id" "$archive" | tee /dev/fd/3 | tar -tzf - \
  | awk '$0 == "./RESTORE.txt" { found = 1 } END { exit !found }' || readable=false
exec 3>&-
wait "$digest_pid"

if [[ "$readable" != true ]]; then
  echo "$source_label could not be read back as a complete tar.gz recovery archive." >&2
  exit 1
fi
actual_digest="$(< "$digest_file")"
if [[ "$actual_digest" != "$recorded_digest" ]]; then
  echo "$source_label does not match its recorded SHA-256 (read $actual_digest, recorded $recorded_digest)." >&2
  exit 1
fi

echo "Verified $source_label: SHA-256 matches and the archive reads back completely; restic check passed for data subset $subset."

# A real restore, not only a read: one database a week, in turn.
RESTORE_DATABASE="${RESTORE_DATABASE:-/usr/local/sbin/swirl-cloud-restore-database}"
METRICS_DIR="${METRICS_DIR:-/var/lib/node_exporter/textfile_collector}"
if [[ -x "$RESTORE_DATABASE" ]] && kubectl get service postgres -n infra >/dev/null 2>&1; then
  export SWIRL_CLOUD_OFFSITE_MOUNTED=1 OFFSITE_MOUNT
  mapfile -t databases < <("$RESTORE_DATABASE" --databases | sort)
  [[ ${#databases[@]} -gt 0 ]] || { echo "The newest PostgreSQL dump lists no database." >&2; exit 1; }
  database="${databases[$(( week % ${#databases[@]} ))]}"
  started=$SECONDS
  "$RESTORE_DATABASE" "$database" --check || { echo "The newest dump of $database did not restore." >&2; exit 1; }
  # The unit's drop-in (configure-node-security.sh) lets it write the metrics folder.
  if [[ -d "$METRICS_DIR" && ! -L "$METRICS_DIR/swirl_cloud_restore_check.prom" ]]; then
    temporary="$(mktemp "$METRICS_DIR/.swirl_cloud_restore_check.XXXXXX")" || temporary=""
    if [[ -n "$temporary" ]]; then
      if {
        printf '# HELP swirl_cloud_restore_check_last_success_timestamp_seconds When a backup was last restored and checked.\n'
        printf '# TYPE swirl_cloud_restore_check_last_success_timestamp_seconds gauge\n'
        printf 'swirl_cloud_restore_check_last_success_timestamp_seconds{kind="postgres-database",database="%s"} %s\n' "$database" "$(date +%s)"
        printf '# HELP swirl_cloud_restore_check_duration_seconds How long that restore took.\n'
        printf '# TYPE swirl_cloud_restore_check_duration_seconds gauge\n'
        printf 'swirl_cloud_restore_check_duration_seconds{kind="postgres-database",database="%s"} %s\n' "$database" "$(( SECONDS - started ))"
      } > "$temporary" && chmod 0644 "$temporary" && mv -f "$temporary" "$METRICS_DIR/swirl_cloud_restore_check.prom"; then
        :
      else
        rm -f -- "$temporary"
        echo "The restore check's metrics could not be written to $METRICS_DIR." >&2
      fi
    else
      echo "The restore check's metrics could not be written to $METRICS_DIR." >&2
    fi
  fi
fi
