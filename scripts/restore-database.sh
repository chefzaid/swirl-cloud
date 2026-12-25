#!/bin/bash
# Restores one PostgreSQL database of the platform from a six-hourly dump
# (backup-postgres.sh), leaving every other database alone:
#
#   ./install.sh --restore --only database NAME [--list] [--from TIME] [--in-place] [--yes]
#   ./install.sh --restore --only database NAME --check     (restore, compare, drop)
#   ./install.sh --restore --only database --databases       (what a dump holds)
#
# By default the database comes back beside the live one, as
# NAME_restored_<dump time>, to compare or copy from. --in-place puts it back
# under its own name after typing NAME: the live database is closed to new
# connections, its sessions ended, and renamed NAME_before_<now>, so the way back
# is renaming the two. Stop the application first, or its writes since the dump
# go to the renamed copy. --list shows the dumps; --from picks one by the start
# of its UTC time (20261207T2015), the newest by default. --check proves a dump
# restores: the copy beside the live database is compared with it (tables) and
# dropped, whatever happens; the weekly backup verification runs it.
#
# Dumps come from /var/backups/swirl-cloud/k3s/postgres, or from the off-node
# restic repository (tag swirl-cloud-postgres) when none is kept on this server.
# The dump is streamed: no plaintext is written to disk. Runs as root.
set -euo pipefail
set +x
umask 077

SCRIPT_DIR="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"
LIB_DIR="$SCRIPT_DIR/lib"
[[ -r "$LIB_DIR/postgres-access.sh" ]] || LIB_DIR=/usr/local/lib/swirl-cloud
# shellcheck source=lib/postgres-access.sh
source "$LIB_DIR/postgres-access.sh"
SECTION="$LIB_DIR/pg-dump-section.awk"

usage() { sed -n '2,/^set /{/^#/s/^# \{0,1\}//p}' "$0"; }
error() { echo "[ERROR] $*" >&2; exit 1; }

arguments=("$@")
database="" from="" in_place=false assume_yes=false list=false check=false databases=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --from) shift; [[ $# -gt 0 ]] || error "Missing value for --from"; from="$1" ;;
        --in-place) in_place=true ;;
        --yes) assume_yes=true ;;
        --list) list=true ;;
        --check) check=true ;;
        --databases) databases=true ;;
        -h|--help) usage; exit 0 ;;
        -*) error "Unknown option: $1 (use --help)" ;;
        *) [[ -z "$database" ]] || error "Name one database"; database="$1" ;;
    esac
    shift
done
[[ "$EUID" -eq 0 ]] || error "Run as root (./install.sh --restore runs it with sudo)."
# Short enough that NAME_restored_<time> stays within PostgreSQL's 63 characters.
[[ "$check" != true || "$in_place" != true ]] || error "--check restores beside the live database, never in place."
[[ "$list" == true || "$databases" == true || "$database" =~ ^[a-z_][a-z0-9_]{0,35}$ ]] || \
    error "Name the database to restore (lower-case letters, digits and _; see --list for what a dump holds)."
[[ -z "$from" || "$from" =~ ^[0-9]{8}(T[0-9]{1,6})?$ ]] || error "--from takes a UTC time such as 20261207T2015."
[[ "$database" != postgres && "$database" != template0 && "$database" != template1 ]] || \
    error "$database is PostgreSQL's own; restore the whole server from the archive instead."

BACKUP_ENVIRONMENT_FILE="${BACKUP_ENVIRONMENT_FILE:-/etc/swirl-cloud/backup.env}"
if [[ -r "$BACKUP_ENVIRONMENT_FILE" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "$BACKUP_ENVIRONMENT_FILE"
    set +a
fi
DUMP_DIR="${BACKUP_DIR:-/var/backups/swirl-cloud/k3s}/postgres"
export KUBECTL_REMOTE_COMMAND_WEBSOCKETS=false

# NFS storage is mounted only for this run, in a private mount namespace, unless
# the caller (the weekly verification) has it mounted at OFFSITE_MOUNT already.
if [[ -n "${BACKUP_NFS_EXPORT:-}" && -z "${SWIRL_CLOUD_PRIVATE_MOUNTS:-}" && -z "${SWIRL_CLOUD_OFFSITE_MOUNTED:-}" ]]; then
    exec unshare -m --propagation private env SWIRL_CLOUD_PRIVATE_MOUNTS=1 "$0" "${arguments[@]}"
fi
OFFSITE_MOUNT="${OFFSITE_MOUNT:-/run/swirl-cloud-restore-database/offsite}"
if [[ -n "${BACKUP_NFS_EXPORT:-}" ]]; then
    export RESTIC_REPOSITORY="$OFFSITE_MOUNT/${BACKUP_NFS_PATH:-swirl-cloud}/restic"
    if [[ -z "${SWIRL_CLOUD_OFFSITE_MOUNTED:-}" ]]; then
        install -d -m 0700 "$OFFSITE_MOUNT"
        mount -t nfs -o vers=3,nolock,soft,timeo=600,retrans=5,ro "$BACKUP_NFS_EXPORT" "$OFFSITE_MOUNT"
    fi
fi

# The dumps, newest first: "local <file>" or "restic <snapshot> <path>", each with its time.
dumps() {
    local file
    while IFS= read -r file; do
        printf '%s local %s\n' "$(basename "$file" .sql.gz | sed 's/^postgresql-//')" "$file"
    done < <(find "$DUMP_DIR" -maxdepth 1 -type f -name 'postgresql-*.sql.gz' 2>/dev/null | sort -r)
    [[ -n "${RESTIC_REPOSITORY:-}" ]] || return 0
    command -v restic >/dev/null || error "restic is required to read the off-node dumps."
    command -v jq >/dev/null || error "jq is required."
    restic snapshots --no-lock --tag swirl-cloud-postgres --json | jq -r '
        sort_by(.time) | reverse | .[] | .id as $id | .paths[] | select(endswith(".sql.gz")) |
        "\(capture("postgresql-(?<t>[0-9TZ]+)\\.sql\\.gz$").t) restic \($id) \(.)"'
}
stream() {  # stream <source> <reference...>: the dump, decompressed, on standard output
    case "$1" in
        local) gzip -dc -- "$2" ;;
        restic) restic dump --no-lock "$2" "$3" | gzip -dc ;;
    esac
}

dumps_raw="$(dumps)"
mapfile -t available < <(awk '!seen[$1]++' <<< "$dumps_raw")
if [[ ${#available[@]} -eq 1 && -z "${available[0]}" ]]; then
    available=()
fi
[[ ${#available[@]} -gt 0 ]] || error "No PostgreSQL dump was found here or in the off-node repository."
if [[ "$list" == true ]]; then
    printf '%s\n' "${available[@]}" | awk '{ printf "%s  %s\n", $1, ($2 == "local" ? "on this server" : "off-node") }'
    exit 0
fi
chosen=""
for entry in "${available[@]}"; do
    [[ -z "$from" || "${entry%% *}" == "$from"* ]] && { chosen="$entry"; break; }
done
[[ -n "$chosen" ]] || error "No dump starts at $from; see --list."
read -r stamp source reference path <<< "$chosen"
if [[ "$databases" == true ]]; then
    (set +o pipefail; stream "$source" "$reference" ${path:+"$path"} 2>/dev/null | awk -v list=1 -f "$SECTION")
    exit 0
fi
echo "Dump of $stamp ($([[ "$source" == local ]] && echo "on this server" || echo off-node))."

# Check the dump holds the database before anything changes (grep stops reading
# at the header, so only its own status counts).
(set +o pipefail; stream "$source" "$reference" ${path:+"$path"} 2>/dev/null | grep -m 1 -qxF -- "-- Database \"$database\" dump") || \
    error "The dump of $stamp has no database $database (--list shows the dumps; psql -l the live ones)."

target="$(postgres_runtime_target infra)" || error "The platform PostgreSQL is not reachable."
admin_user="$(kubectl get secret postgres-secret -n infra -o jsonpath='{.data.POSTGRES_USER}' | base64 -d)"
admin_password="$(kubectl get secret postgres-secret -n infra -o jsonpath='{.data.POSTGRES_PASSWORD}' | base64 -d)"
# psql in the database pod, statements from standard input after the two
# credential lines (never in arguments or the environment), without statement
# logging, which would copy the restored rows and role passwords into the logs.
psql_in_pod() {
    { printf '%s\n%s\n' "$admin_user" "$admin_password"; cat; } | kubectl exec -i -n infra "$target" -c postgres -- sh -ceu '
        IFS= read -r user
        IFS= read -r PGPASSWORD
        export PGPASSWORD PGOPTIONS="-c log_statement=none"
        exec psql -X -q -v ON_ERROR_STOP=1 --host=127.0.0.1 --username="$user" --dbname=postgres "$@"' sh "$@"
}
exists() { [[ "$(printf "SELECT 1 FROM pg_database WHERE datname = '%s';\n" "$1" | psql_in_pod -tA)" == 1 ]]; }
tables() { printf '\\connect %s\nSELECT count(*) FROM pg_stat_user_tables;\n' "$1" | psql_in_pod -tA; }

stream_errors=""
drop_on_exit=false
cleanup_restore() {
    [[ -z "$stream_errors" ]] || rm -f -- "$stream_errors"
    [[ "$drop_on_exit" != true ]] || printf 'DROP DATABASE IF EXISTS %s;\n' "$restored" | psql_in_pod || true
}
trap cleanup_restore EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
name_stamp="$(tr '[:upper:]' '[:lower:]' <<< "${stamp%Z}")"
if [[ "$in_place" == true ]]; then
    restored="$database"
    before="${database}_before_$(date -u +%Y%m%dt%H%M%S)"
    if exists "$database"; then
        echo "The live database $database is closed to new connections, its sessions ended, and kept as $before."
        if [[ "$assume_yes" != true ]]; then
            [[ -t 0 ]] || error "Confirm with --yes when no terminal is attached."
            read -r -p "Type $database to restore it in place: " answer
            [[ "$answer" == "$database" ]] || error "Nothing was changed."
        fi
        psql_in_pod <<SQL
ALTER DATABASE $database ALLOW_CONNECTIONS false;
SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE datname = '$database' AND pid <> pg_backend_pid();
ALTER DATABASE $database RENAME TO $before;
SQL
    fi
    section=(awk -v database="$database" -f "$SECTION")
else
    restored="${database}_restored_${name_stamp}"
    ! exists "$restored" || error "$restored already exists; drop it or restore another dump."
    section=(awk -v database="$database" -v rename="$restored" -f "$SECTION")
    # A check never leaves its copy behind, finished or not.
    [[ "$check" != true ]] || drop_on_exit=true
fi

echo "Restoring $database from $stamp as $restored..."
started=$SECONDS
stream_errors="$(mktemp)"
set +o pipefail
stream "$source" "$reference" ${path:+"$path"} 2> "$stream_errors" | "${section[@]}" | psql_in_pod --output=/dev/null
statuses=("${PIPESTATUS[@]}")
set -o pipefail
# The section ends before the dump does, so its reader stops early and the dump's
# stream ends on a broken pipe (SIGPIPE in a shell, an EPIPE error under systemd,
# which ignores the signal): its status says nothing. The reader's does: it exits
# 0 only after the section's end, and 4 when the dump was cut short before it.
if (( statuses[1] != 0 || statuses[2] != 0 )); then
    cat "$stream_errors" >&2
    rm -f -- "$stream_errors"
    echo "[ERROR] The restore stopped (dump ${statuses[0]}, section ${statuses[1]}, psql ${statuses[2]}); $restored is incomplete. Drop it before trying again." >&2
    [[ "$in_place" != true ]] || echo "[ERROR] The live database is kept as $before: rename it back to $database to undo." >&2
    exit 1
fi
rm -f -- "$stream_errors"
elapsed=$((SECONDS - started))
if [[ "$check" == true ]]; then
    live_tables="$(tables "$database" 2>/dev/null || echo 0)"
    restored_tables="$(tables "$restored")"
    printf 'DROP DATABASE %s;\n' "$restored" | psql_in_pod
    drop_on_exit=false
    [[ "$restored_tables" =~ ^[0-9]+$ ]] || error "The restored copy of $database could not be read."
    if (( restored_tables == 0 && ${live_tables:-0} > 0 )); then
        error "The dump of $stamp restored $database with no tables (the live database has $live_tables)."
    fi
    echo "Checked $database from $stamp: restored in $elapsed s with $restored_tables tables (live: $live_tables), copy dropped."
    exit 0
fi
unset admin_password
echo "Restored $database from $stamp as $restored in $elapsed s."
if [[ "$in_place" == true ]]; then
    echo "The database before the restore is $before; drop it once the application is checked."
else
    echo "Compare or copy from $restored, then drop it: DROP DATABASE $restored;"
fi
