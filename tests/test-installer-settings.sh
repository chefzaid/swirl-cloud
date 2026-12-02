#!/usr/bin/env bash
# Guard scripts/lib/installer-settings.sh in unattended runs: off-node backups
# turn on only when storage settings are given and then need HTTPS, a valid
# region and bucket, credentials and a long enough password (NFS needs
# host:/path); local-only backups warn; a GitHub SSH remote becomes its HTTPS
# URL; the GitOps URL must be an HTTP(S) .git repository and the old mapping
# variable is refused with a pointer to its replacements.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT

# Each case runs in its own shell; error() ends it with status 3 and its message.
case_run() {
    bash -c '
        set -euo pipefail
        error() { printf "ERROR %s\n" "$*"; exit 3; }
        warn() { printf "WARN %s\n" "$*"; }
        info() { :; }
        ask_with_default() { return 1; }
        # The installer defines every setting before these functions run.
        for name in BACKUP_STORAGE BACKUP_S3_ENDPOINT BACKUP_S3_REGION BACKUP_S3_BUCKET BACKUP_S3_ACCESS_KEY BACKUP_S3_SECRET_KEY \
            BACKUP_NFS_EXPORT BACKUP_NFS_PATH BACKUP_REPOSITORY_PASSWORD BACKUP_REPOSITORY_PASSWORD_MIN_LENGTH BACKUP_TIME \
            BACKUP_KEEP_LOCAL LONGHORN_BACKUP_CRON LONGHORN_BACKUP_EXCLUDE CONFIGURE_OFFSITE_BACKUPS CONFIGURE_REPOSITORY_SYNC \
            GITOPS_REPOSITORY_URL GITLAB_GROUP_NAME GITLAB_PROJECT_PATH; do
            declare "$name=${!name:-}"
        done
        source "$1/scripts/lib/installer-prompts.sh"
        source "$1/scripts/lib/installer-settings.sh"
        shift
        eval "$*"
    ' case "$ROOT" "$@"
}
expect_error() {
    local message="$1"; shift
    local output status=0
    output="$(case_run "$@")" || status=$?
    [[ $status == 3 && "$output" == *"$message"* ]] || fail "Expected '$message', got ($status) $output"
}
S3='AUTO_APPROVE=true BACKUP_S3_ENDPOINT=https://s3.example.com BACKUP_S3_REGION=eu-west-1 BACKUP_S3_BUCKET=swirl-backups
    BACKUP_S3_ACCESS_KEY=ak BACKUP_S3_SECRET_KEY=sk BACKUP_REPOSITORY_PASSWORD=a-long-enough-passphrase CONFIGURE_OFFSITE_BACKUPS='

output="$(case_run 'AUTO_APPROVE=true CONFIGURE_OFFSITE_BACKUPS= BACKUP_S3_ENDPOINT= BACKUP_S3_BUCKET= BACKUP_S3_ACCESS_KEY= BACKUP_S3_SECRET_KEY= BACKUP_NFS_EXPORT=
    configure_backup_destination; echo "OFFSITE $CONFIGURE_OFFSITE_BACKUPS"')"
[[ "$output" == *"WARN Backups will remain local"* && "$output" == *"OFFSITE false"* ]] || fail "Local-only backups: $output"

output="$(case_run "$S3; configure_backup_destination; echo \"OFFSITE \$CONFIGURE_OFFSITE_BACKUPS \$BACKUP_STORAGE\"")"
[[ "$output" == "OFFSITE true s3" ]] || fail "S3 settings do not turn off-node backups on: $output"

expect_error "must use HTTPS" "$S3 BACKUP_S3_ENDPOINT=http://s3.example.com; configure_backup_destination"
expect_error "BACKUP_S3_REGION is invalid" "$S3 BACKUP_S3_REGION='eu west'; configure_backup_destination"
expect_error "BACKUP_S3_BUCKET is invalid" "$S3 BACKUP_S3_BUCKET=-bad; configure_backup_destination"
expect_error "credentials are required" "$S3 BACKUP_S3_SECRET_KEY=; configure_backup_destination"
expect_error "at least 16 characters" "$S3 BACKUP_REPOSITORY_PASSWORD=short; configure_backup_destination"
expect_error "must be 12 or more" "$S3 BACKUP_REPOSITORY_PASSWORD_MIN_LENGTH=8; configure_backup_destination"
expect_error "must be true or false" "$S3 CONFIGURE_OFFSITE_BACKUPS=perhaps; configure_backup_destination"
expect_error "BACKUP_STORAGE must be s3 or nfs" "$S3 BACKUP_STORAGE=ftp; configure_backup_destination"
expect_error "must be host:/path" "$S3 BACKUP_STORAGE=nfs BACKUP_NFS_EXPORT=nfs.example.com; configure_backup_destination"
output="$(case_run "$S3 BACKUP_STORAGE=nfs BACKUP_NFS_EXPORT=nfs.example.com:/export/swirl; configure_backup_destination; echo OK")"
[[ "$output" == OK ]] || fail "A valid NFS export is refused: $output"

repo="$STATE/repo"; mkdir -p "$repo/scripts"; git -C "$repo" init -q
for remote in git@github.com:acme/swirl-cloud.git ssh://git@github.com/acme/swirl-cloud.git https://github.com/acme/swirl-cloud.git; do
    git -C "$repo" remote remove origin 2>/dev/null || true
    git -C "$repo" remote add origin "$remote"
    url="$(case_run "SCRIPT_DIR='$repo/scripts'; github_repository_url")"
    [[ "$url" == https://github.com/acme/swirl-cloud.git ]] || fail "$remote became '$url'"
done
git -C "$repo" remote set-url origin https://gitlab.example.com/acme/swirl-cloud.git
if case_run "SCRIPT_DIR='$repo/scripts'; github_repository_url" >/dev/null; then fail 'A non-GitHub remote is returned'; fi

SYNC="AUTO_APPROVE=true CONFIGURE_REPOSITORY_SYNC=false GITLAB_GROUP_PATH=acme GITLAB_PROJECT_NAME=swirl-cloud SCRIPT_DIR='$repo/scripts'"
output="$(case_run "$SYNC GITOPS_REPOSITORY_URL=https://gitlab.example.com/acme/swirl-cloud.git; configure_repository_delivery; echo \"\$GITLAB_PROJECT_PATH\"")"
[[ "$output" == acme/swirl-cloud ]] || fail "Unexpected project path: $output"
expect_error "HTTP(S) .git repository" "$SYNC GITOPS_REPOSITORY_URL=git@gitlab.example.com:acme/x.git; configure_repository_delivery"
expect_error "HTTP(S) .git repository" "$SYNC GITOPS_REPOSITORY_URL='https://example.com/a b.git'; configure_repository_delivery"
expect_error "top-level group" "$SYNC GITLAB_GROUP_PATH=acme/sub GITOPS_REPOSITORY_URL=https://example.com/a.git; configure_repository_delivery"
expect_error "REPOSITORY_SYNC_MAPPINGS was replaced" "$SYNC REPOSITORY_SYNC_MAPPINGS=x GITOPS_REPOSITORY_URL=https://example.com/a.git; configure_repository_delivery"

printf '[PASS] Installer settings\n'
