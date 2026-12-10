#!/usr/bin/env bash
# Guard the record of the files the platform installs (scripts/lib/platform-files.sh),
# which AIDE's weekly report uses to count them apart: a file is recorded with its
# content, mode and owner, a folder alone with its mode and owner (never what it
# holds), a whole tree with everything in it and, as removed, what it no longer
# holds; a link with its target; a deleted path as removed. The manifest is 0600 in
# a 0700 folder, reruns replace a path's line, and a failure only warns.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
# shellcheck source=../scripts/lib/platform-files.sh
source "$ROOT/scripts/lib/platform-files.sh"
PLATFORM_FILES_MANIFEST="$STATE/state/platform-files"
# Run as the test user: the library would use sudo otherwise.
sudo() { "$@"; }
line() { awk -F '\t' -v path="$1" '$5 == path' "$PLATFORM_FILES_MANIFEST"; }
field() { line "$1" | cut -f "$2"; }

mkdir -p "$STATE/etc/units" "$STATE/lib/tree/sub"
printf 'unit\n' > "$STATE/etc/units/a.service"
printf 'other\n' > "$STATE/etc/units/not-ours.service"
chmod 0640 "$STATE/etc/units/a.service"
printf 'one\n' > "$STATE/lib/tree/one"
printf 'two\n' > "$STATE/lib/tree/sub/two"
ln -s a.service "$STATE/etc/units/a.link"

record_platform_files "$STATE/etc/units" "$STATE/etc/units/a.service" "$STATE/etc/units/a.link" "$STATE/never-there"
[[ "$(stat -c %a "$PLATFORM_FILES_MANIFEST")" == 600 ]] || fail 'The manifest is not 0600'
[[ "$(stat -c %a "$STATE/state")" == 700 ]] || fail 'The manifest folder is not 0700'
[[ "$(field "$STATE/etc/units/a.service" 1)" == file ]] || fail 'The file is not recorded'
[[ "$(field "$STATE/etc/units/a.service" 2)" == "$(sha256sum "$STATE/etc/units/a.service" | cut -d' ' -f1)" ]] ||
    fail 'The file is recorded without its SHA-256'
[[ "$(field "$STATE/etc/units/a.service" 3)" == "640:$(id -u):$(id -g)" ]] || fail 'The file is recorded without its mode and owner'
[[ "$(field "$STATE/etc/units" 1)" == dir ]] || fail 'The folder is not recorded'
[[ -z "$(line "$STATE/etc/units/not-ours.service")" ]] || fail 'Recording a folder recorded what it holds'
[[ "$(field "$STATE/etc/units/a.link" 1) $(field "$STATE/etc/units/a.link" 2)" == 'link a.service' ]] || fail 'The link is not recorded with its target'
[[ -z "$(line "$STATE/never-there")" ]] || fail 'A path never recorded is recorded as removed'

# A whole tree; then a file leaves it and another file is deleted.
record_platform_tree "$STATE/lib/tree"
for path in "$STATE/lib/tree" "$STATE/lib/tree/sub" "$STATE/lib/tree/one" "$STATE/lib/tree/sub/two"; do
    [[ -n "$(line "$path")" ]] || fail "The tree's $path is not recorded"
done
rm "$STATE/lib/tree/sub/two" "$STATE/etc/units/a.service"
printf 'one, rewritten\n' > "$STATE/lib/tree/one"
record_platform_tree "$STATE/lib/tree"
record_platform_files "$STATE/etc/units/a.service"
[[ "$(field "$STATE/lib/tree/sub/two" 1)" == removed ]] || fail 'A file the tree no longer holds is not recorded as removed'
[[ "$(field "$STATE/etc/units/a.service" 1)" == removed ]] || fail 'A deleted file is not recorded as removed'
[[ "$(field "$STATE/lib/tree/one" 2)" == "$(sha256sum "$STATE/lib/tree/one" | cut -d' ' -f1)" ]] || fail 'A rerun keeps the old hash'
[[ "$(grep -c "	$STATE/lib/tree/one\$" "$PLATFORM_FILES_MANIFEST")" == 1 ]] || fail 'A rerun adds a second line for a path'
[[ -z "$(find "$STATE/state" -name '.platform-files.*')" ]] || fail 'A temporary manifest is left behind'

# A failure warns and does not stop the caller.
PLATFORM_FILES_MANIFEST=/proc/no-such/platform-files
output="$(record_platform_files "$STATE/lib/tree/one" 2>&1)" || fail 'A failed record stops the caller'
grep -q 'Could not record platform files' <<< "$output" || fail "A failed record does not warn: $output"

# Every script that installs host files records them.
for script in configure-node-security.sh configure-evidence-schedule.sh configure-first-steps-refresh.sh configure-k3s-backups.sh \
    audit-seal-daily.sh evidence-pack-monthly.sh configure-k3s-api-endpoint.sh configure-k3s-kubelet-memory.sh configure-k3s-audit.sh \
    configure-k3s-oidc.sh configure-k3s-control-plane-network.sh configure-ha-control-planes.sh configure-k3s-ha.sh \
    configure-k3s-apparmor.sh configure-longhorn-host.sh configure-vault.sh lib/node-access-policy.sh ../install-control-plane.sh; do
    grep -Eq 'record_platform_(files|tree) ' "$ROOT/scripts/$script" || fail "$script installs host files without recording them"
done
for shipper in add-k3s-workers.sh reconcile-control-plane-access.sh; do
    grep -q 'lib/platform-files.sh' "$ROOT/scripts/$shipper" || fail "$shipper does not ship the library configure-node-security.sh sources"
done
# Sandboxed services that record (the nightly seal, the monthly pack) may write the
# manifest's own folder, and only that folder of /var/lib/swirl-cloud.
for unit in swirl-cloud-audit-seal.service swirl-cloud-evidence-pack.service; do
    grep -Eq '^ReadWritePaths=.* -/var/lib/swirl-cloud/platform-files\.d( |$)' "$ROOT/config/host/$unit" ||
        fail "$unit cannot write the platform files record"
    grep -Eq '^ReadWritePaths=.*(^| )/var/lib/swirl-cloud( |$)' "$ROOT/config/host/$unit" && fail "$unit may write all of /var/lib/swirl-cloud"
done
[[ "$(dirname "$(bash -c "source '$ROOT/scripts/lib/platform-files.sh'; echo \"\$PLATFORM_FILES_MANIFEST\"")")" == /var/lib/swirl-cloud/platform-files.d ]] ||
    fail 'The manifest is not in its own folder'
printf '[PASS] Platform files record\n'
