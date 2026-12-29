#!/usr/bin/env bash
# Guard the host metrics scripts the baseline installs, without a host: the
# pending-reboot metric keeps the first time a reboot was requested while later
# updates rewrite the flag and clears once the host rebooted, and a maintenance
# unit's metrics keep its last success across failed runs, for unit names that
# are safe to put in a file name and a label only.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../scripts" && pwd)"
# shellcheck source=../scripts/lib/host-baseline.sh
source "$SCRIPT_DIR/lib/host-baseline.sh"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
METRICS_DIR="$STATE/textfile"
mkdir -p "$METRICS_DIR" "$STATE/scripts"
# Capture what the baseline would install; move host paths under $STATE.
DROPINS="$STATE/dropins.log"
write_root_file() {
    if [[ "$1" == /etc/systemd/system/*.service.d/50-swirl-cloud-metrics.conf ]]; then
        printf '%s\n' "$1" >> "$DROPINS"
        cat >/dev/null
        return 0
    fi
    [[ "$1" == /usr/local/sbin/* ]] || { cat >/dev/null; return 0; }
    sed "s#/var/lib/node_exporter/textfile_collector#$METRICS_DIR#g; s#/var/run/reboot-required#$STATE/reboot-required#g; s#/var/log/aide/aide.log#$STATE/aide.log#g; s#/var/log/dpkg.log#$STATE/dpkg.log#g; s#/var/lib/swirl-cloud/platform-files.d/manifest#$STATE/platform-files#g" \
        > "$STATE/scripts/${1##*/}"
}
sudo() { :; }
configure_reboot_required_metrics
configure_host_unit_metrics
for expected_unit in swirl-cloud-k3s-backup swirl-cloud-k3s-backup-verify swirl-cloud-postgres-dump \
    swirl-cloud-vault-unseal swirl-cloud-etcd-defrag swirl-cloud-game-day \
    swirl-cloud-registry-probe swirl-cloud-first-steps dailyaidecheck; do
    grep -qx "/etc/systemd/system/${expected_unit}.service.d/50-swirl-cloud-metrics.conf" "$DROPINS" || \
        fail "Missing metrics drop-in for ${expected_unit}.service"
done
REBOOT="$STATE/scripts/swirl-cloud-reboot-metrics"
UNIT="$STATE/scripts/swirl-cloud-unit-metrics"
[[ -s "$REBOOT" && -s "$UNIT" ]] || fail 'The metrics scripts are not installed'
metric() { awk -v name="$2" '$1 == name || index($1, name "{") == 1 {print $2}' "$METRICS_DIR/$1"; }
check() { command -v promtool >/dev/null 2>&1 || return 0; promtool check metrics < "$METRICS_DIR/$1" || fail "$1 is not valid exposition format"; }

# Pending reboot.
bash "$REBOOT"
[[ "$(metric swirl_cloud_reboot.prom swirl_cloud_reboot_required)" == 0 ]] || fail 'A reboot is reported without the flag'
[[ "$(metric swirl_cloud_reboot.prom swirl_cloud_reboot_required_since_timestamp_seconds)" == 0 ]] || fail 'A reboot time is reported without the flag'
touch -d '2026-11-20 10:00:00 UTC' "$STATE/reboot-required"
bash "$REBOOT"
first="$(date -u -d '2026-11-20 10:00:00 UTC' +%s)"
[[ "$(metric swirl_cloud_reboot.prom swirl_cloud_reboot_required)" == 1 ]] || fail 'The flag is not reported'
[[ "$(metric swirl_cloud_reboot.prom swirl_cloud_reboot_required_since_timestamp_seconds)" == "$first" ]] || fail 'The reboot is not dated by the flag'
touch -d '2026-11-23 10:00:00 UTC' "$STATE/reboot-required"
bash "$REBOOT"
[[ "$(metric swirl_cloud_reboot.prom swirl_cloud_reboot_required_since_timestamp_seconds)" == "$first" ]] || fail 'A later update resets how long the reboot has waited'
check swirl_cloud_reboot.prom
rm "$STATE/reboot-required"
bash "$REBOOT"
[[ "$(metric swirl_cloud_reboot.prom swirl_cloud_reboot_required_since_timestamp_seconds)" == 0 ]] || fail 'The reboot stays pending after the host rebooted'
[[ -z "$(find "$METRICS_DIR" -name '.swirl_cloud_*')" ]] || fail 'A temporary metrics file is left behind'

# Pending security updates: counted from apt's simulation, dated from the first
# time they were seen, cleared once installed; nothing is written when apt fails.
mkdir -p "$STATE/aptbin"
apt_says() { printf '#!/bin/sh\n[ -n "$FAIL" ] && exit 100\nprintf "%%s\\n" %s\n' "$*" > "$STATE/aptbin/apt-get"; chmod +x "$STATE/aptbin/apt-get"; }
apt_says "'Inst libssl3 [3.0.1] (3.0.2 Ubuntu:24.04/noble-security [amd64])'" "'Inst vim [9.1] (9.2 Ubuntu:24.04/noble-updates [amd64])'"
PATH="$STATE/aptbin:$PATH" bash "$REBOOT"
[[ "$(metric swirl_cloud_security_updates.prom swirl_cloud_security_updates_pending)" == 1 ]] || \
    fail "Only the security update counts: $(cat "$METRICS_DIR/swirl_cloud_security_updates.prom")"
since="$(metric swirl_cloud_security_updates.prom swirl_cloud_security_updates_pending_since_timestamp_seconds)"
[[ "$since" =~ ^[1-9][0-9]*$ ]] || fail 'A pending security update is not dated'
check swirl_cloud_security_updates.prom
sleep 1
PATH="$STATE/aptbin:$PATH" bash "$REBOOT"
[[ "$(metric swirl_cloud_security_updates.prom swirl_cloud_security_updates_pending_since_timestamp_seconds)" == "$since" ]] || \
    fail 'A later check resets how long security updates have waited'
PATH="$STATE/aptbin:$PATH" FAIL=1 bash "$REBOOT"
[[ "$(metric swirl_cloud_security_updates.prom swirl_cloud_security_updates_pending)" == 1 ]] || fail 'A failed simulation changes the count'
apt_says "'Inst vim [9.1] (9.2 Ubuntu:24.04/noble-updates [amd64])'"
PATH="$STATE/aptbin:$PATH" bash "$REBOOT"
[[ "$(metric swirl_cloud_security_updates.prom swirl_cloud_security_updates_pending)" == 0 &&
   "$(metric swirl_cloud_security_updates.prom swirl_cloud_security_updates_pending_since_timestamp_seconds)" == 0 ]] || \
    fail "Installed updates still count: $(cat "$METRICS_DIR/swirl_cloud_security_updates.prom")"

# Maintenance unit results.
FILE=swirl_cloud_unit_swirl_cloud_k3s_backup_service.prom
SERVICE_RESULT=success bash "$UNIT" swirl-cloud-k3s-backup.service
success="$(metric "$FILE" swirl_cloud_systemd_unit_last_success_timestamp_seconds)"
[[ -n "$success" && "$(metric "$FILE" swirl_cloud_systemd_unit_last_run_success)" == 1 ]] || fail "A successful run is not recorded: $(cat "$METRICS_DIR/$FILE")"
grep -Fq 'swirl_cloud_systemd_unit_last_run_success{unit="swirl-cloud-k3s-backup.service"} 1' "$METRICS_DIR/$FILE" || fail 'The unit label is missing'
check "$FILE"
sleep 1
SERVICE_RESULT=exit-code bash "$UNIT" swirl-cloud-k3s-backup.service
[[ "$(metric "$FILE" swirl_cloud_systemd_unit_last_run_success)" == 0 ]] || fail 'A failed run is reported as a success'
[[ "$(metric "$FILE" swirl_cloud_systemd_unit_last_success_timestamp_seconds)" == "$success" ]] || fail 'A failed run loses the last success'
env -u SERVICE_RESULT bash "$UNIT" dailyaidecheck.service
[[ "$(metric swirl_cloud_unit_dailyaidecheck_service.prom swirl_cloud_systemd_unit_last_run_success)" == 0 ]] || \
    fail 'A run without a result is a success'
grep -q swirl_cloud_systemd_unit_last_success "$METRICS_DIR/swirl_cloud_unit_dailyaidecheck_service.prom" && fail 'A unit that never succeeded has a last success'
for unit in 'bad"unit' 'a/b' '../x' 'x y'; do
    if bash "$UNIT" "$unit" 2>/dev/null; then fail "Unit name '$unit' is accepted"; fi
done
[[ "$(find "$METRICS_DIR" -name 'swirl_cloud_unit_*' | wc -l)" == 2 ]] || fail 'An unsafe unit name writes a metrics file'

# node-exporter (UID 65534) traverses every level: the installer's umask 077 would
# otherwise leave /var/lib/node_exporter 0700 and hide every textfile metric.
calls="$(bash -c 'sudo() { printf "%s\n" "$*"; }; source "$1/lib/host-baseline.sh"; configure_metrics_textfile_directory' _ "$SCRIPT_DIR")"
[[ "$calls" == "install -d -o root -g root -m 0755 /var/lib/node_exporter /var/lib/node_exporter/textfile_collector" ]] \
  || fail "The textfile directory's parent is not made traversable: $calls"


# AIDE: the findings of the last check, not only that it ran, less the files of
# packages dpkg installed or upgraded since the previous check (dpkg's own records
# of them included); a configuration change counts.
dpkg() { return 0; }
edit_root_file() { :; }
info() { :; }
configure_file_integrity
AIDE="$STATE/scripts/swirl-cloud-aide-metrics"
[[ -s "$AIDE" ]] || fail 'The AIDE findings exporter is not installed'
grep -q 'ExecStopPost=-+/usr/local/sbin/swirl-cloud-aide-metrics' "$SCRIPT_DIR/lib/host-baseline.sh" || \
    fail 'The AIDE findings are not exported after each check'
mkdir -p "$STATE/bin"
printf '#!/bin/sh\n[ "$2" = openssl:amd64 ] || exit 1\nprintf "/usr/bin/openssl\\n/usr/share/doc/old/changelog\\n"\n' > "$STATE/bin/dpkg"
chmod +x "$STATE/bin/dpkg"
printf '%s\n' 'Start timestamp: 2026-11-29 03:29:23 +0000 (AIDE 0.19.2)' > "$STATE/aide.log.0"
printf '%s\n' '2026-11-20 06:00:00 upgrade libnew:amd64 1.0 1.1' '2026-12-01 06:00:00 upgrade openssl:amd64 3.0.1 3.0.2' \
    '2026-12-01 06:00:01 status installed openssl:amd64 3.0.2' > "$STATE/dpkg.log"
rule='---------------------------------------------------'
printf '%s\n' 'Start timestamp: 2026-12-06 03:21:24 +0000 (AIDE 0.19.2)' 'AIDE found differences between database and filesystem!!' '' \
    'Summary:' '  Total number of entries:	299330' '  Added entries:		2' '  Removed entries:		1' '  Changed entries:		4' '' \
    "$rule" 'Added entries:' "$rule" '' 'f++++++++++++++++: /usr/lib/x86_64-linux-gnu/libnew.so' 'f++++++++++++++++: /etc/cron.d/unknown' '' \
    "$rule" 'Removed entries:' "$rule" '' 'f-----------------: /usr/share/doc/old/changelog' '' \
    "$rule" 'Changed entries:' "$rule" '' 'f   ...    .C...  : /usr/bin/openssl' 'f   ...    .C...  : /etc/ssh/sshd_config' \
    'f   ...    .C...  : /var/lib/dpkg/info/openssl.md5sums' 'f   ...    .C...  : /var/lib/dpkg/status' '' \
    "$rule" 'Detailed information about changes:' "$rule" '' 'File: /etc/shadow' > "$STATE/aide.log"
PATH="$STATE/bin:$PATH" python3 "$AIDE"
for expected in 'entries added 2' 'entries removed 0' 'entries changed 1' 'package_entries added 0' 'package_entries removed 1' \
    'package_entries changed 3'; do
    read -r kind change value <<< "$expected"
    [[ "$(metric swirl_cloud_aide.prom "swirl_cloud_aide_${kind}{change=\"$change\"}")" == "$value" ]] || \
        fail "AIDE's $kind $change should be $value: $(cat "$METRICS_DIR/swirl_cloud_aide.prom")"
done
[[ "$(metric swirl_cloud_aide.prom swirl_cloud_aide_report_timestamp_seconds)" == "$(date -u -d '2026-12-06 03:21:24' +%s)" ]] || \
    fail 'The report is not dated by its check'
check swirl_cloud_aide.prom
printf '%s\n' 'Start timestamp: 2026-12-13 03:00:00 +0000 (AIDE 0.19.2)' \
    'AIDE found NO differences between database and filesystem. Looks okay!!' > "$STATE/aide.log"
PATH="$STATE/bin:$PATH" python3 "$AIDE"
[[ "$(grep -c '^swirl_cloud_aide_entries{change="[a-z]*"} 0$' "$METRICS_DIR/swirl_cloud_aide.prom")" == 3 ]] || \
    fail "A clean check does not clear the findings: $(cat "$METRICS_DIR/swirl_cloud_aide.prom")"
: > "$STATE/aide.log"
PATH="$STATE/bin:$PATH" python3 "$AIDE"
[[ "$(metric swirl_cloud_aide.prom swirl_cloud_aide_report_timestamp_seconds)" == "$(date -u -d '2026-12-13 03:00:00' +%s)" ]] || \
    fail 'An empty report changes the last findings'
[[ -z "$(find "$METRICS_DIR" -name '.swirl_cloud_aide*')" ]] || fail 'A temporary AIDE metrics file is left behind'
# The platform's own recorded installs count apart only while they hold exactly
# what was recorded, and so do the deletions it recorded; an edited, re-permissioned,
# planted or otherwise deleted file stays a finding.
# shellcheck source=../scripts/lib/platform-files.sh
source "$SCRIPT_DIR/lib/platform-files.sh"
units="$STATE/host/units"
mkdir -p "$units"
for name in kept edited chmodded deleted vanished; do printf 'as installed\n' > "$units/$name.service"; done
# A known mode whatever the umask, so the later chmod changes it.
chmod 0644 "$units"/*.service
python3 -c "$PLATFORM_FILES_RECORDER" path "$STATE/platform-files" "$units" "$units"/{kept,edited,chmodded,deleted,vanished}.service
printf 'edited by hand\n' > "$units/edited.service"
chmod 0600 "$units/chmodded.service"
rm "$units/deleted.service" "$units/vanished.service"
python3 -c "$PLATFORM_FILES_RECORDER" path "$STATE/platform-files" "$units/deleted.service"
printf 'planted\n' > "$units/planted.service"
printf '%s\n' 'Start timestamp: 2026-12-20 03:00:00 +0000 (AIDE 0.19.2)' 'AIDE found differences between database and filesystem!!' '' \
    "$rule" 'Added entries:' "$rule" '' "f++++++++++++++++: $units/kept.service" "f++++++++++++++++: $units/planted.service" '' \
    "$rule" 'Removed entries:' "$rule" '' "f-----------------: $units/deleted.service" "f-----------------: $units/vanished.service" \
    "f-----------------: $units/never-recorded.service" '' \
    "$rule" 'Changed entries:' "$rule" '' "d   ...    .C...  : $units" "f   ...    .C...  : $units/edited.service" \
    "f   ...    .C...  : $units/chmodded.service" '' > "$STATE/aide.log"
PATH="$STATE/bin:$PATH" python3 "$AIDE"
for expected in 'entries added 1' 'entries removed 2' 'entries changed 2' 'platform_entries added 1' 'platform_entries removed 1' \
    'platform_entries changed 1' 'package_entries changed 0'; do
    read -r kind change value <<< "$expected"
    [[ "$(metric swirl_cloud_aide.prom "swirl_cloud_aide_${kind}{change=\"$change\"}")" == "$value" ]] || \
        fail "AIDE's $kind $change should be $value: $(cat "$METRICS_DIR/swirl_cloud_aide.prom")"
done
check swirl_cloud_aide.prom
# Without a record, every entry is a finding.
rm "$STATE/platform-files"
PATH="$STATE/bin:$PATH" python3 "$AIDE"
[[ "$(metric swirl_cloud_aide.prom 'swirl_cloud_aide_entries{change="changed"}')" == 3 ]] || \
    fail "Without a record the platform's files are not findings: $(cat "$METRICS_DIR/swirl_cloud_aide.prom")"

# Upgraded Python packages' recompiled __pycache__ bytecode, purged kernels'
# removed trees, and newly installed kernels' initrd/depmod outputs count as
# package changes; a planted .pyc or an added file under a purged kernel tree
# stays a finding.
cat > "$STATE/bin/dpkg" <<'STUB'
#!/bin/sh
case "$2" in
  python3-foo:all) printf '/usr/lib/python3/dist-packages/foo/mod.py\n' ;;
  *) exit 1 ;;
esac
STUB
chmod +x "$STATE/bin/dpkg"
printf '%s\n' \
  '2026-12-11 06:00:00 upgrade python3-foo:all 1.0 1.1' \
  '2026-12-11 06:00:01 install linux-image-7.0.0-48-generic:amd64 <none> 7.0.0-48' \
  '2026-12-11 06:00:02 purge linux-headers-7.0.0-44:all 7.0.0-44 <none>' \
  '2026-12-11 06:00:03 purge linux-modules-7.0.0-44-generic:amd64 7.0.0-44 <none>' > "$STATE/dpkg.log"
printf '%s\n' 'Start timestamp: 2026-12-06 03:21:24 +0000 (AIDE 0.19.2)' > "$STATE/aide.log.0"
printf '%s\n' 'Start timestamp: 2026-12-13 03:22:13 +0000 (AIDE 0.19.2)' 'AIDE found differences between database and filesystem!!' '' \
  "$rule" 'Added entries:' "$rule" '' \
  'f++++++++++++++++: /boot/initrd.img-7.0.0-48-generic' \
  'f++++++++++++++++: /usr/lib/modules/7.0.0-48-generic/modules.dep' \
  'f++++++++++++++++: /usr/lib/modules/7.0.0-44-generic/evil.ko' '' \
  "$rule" 'Removed entries:' "$rule" '' \
  'f-----------------: /usr/src/linux-headers-7.0.0-44/include/linux/fs.h' \
  'f-----------------: /usr/lib/modules/7.0.0-44-generic/kernel/fs/ext4.ko' \
  'f-----------------: /usr/lib/modprobe.d/blacklist_linux_7.0.0-44-generic.conf' \
  'f-----------------: /var/lib/dpkg/info/linux-headers-7.0.0-44.list' \
  'f-----------------: /etc/ssh/sshd_config' '' \
  "$rule" 'Changed entries:' "$rule" '' \
  'f   ...    .C...  : /boot/grub/grub.cfg' \
  'l   ...    .C...  : /boot/vmlinuz' \
  'd   ...    .C...  : /usr/lib/python3/dist-packages/foo/__pycache__' \
  'f   ...    .C...  : /usr/lib/python3/dist-packages/foo/__pycache__/mod.cpython-314.pyc' \
  'f   ...    .C...  : /usr/lib/python3/dist-packages/foo/__pycache__/planted.cpython-314.pyc' '' > "$STATE/aide.log"
PATH="$STATE/bin:$PATH" python3 "$AIDE"
for expected in 'entries added 1' 'entries removed 1' 'entries changed 1' \
    'package_entries added 2' 'package_entries removed 4' 'package_entries changed 4'; do
    read -r kind change value <<< "$expected"
    [[ "$(metric swirl_cloud_aide.prom "swirl_cloud_aide_${kind}{change=\"$change\"}")" == "$value" ]] || \
        fail "AIDE kernel/pyc $kind $change should be $value: $(cat "$METRICS_DIR/swirl_cloud_aide.prom")"
done
check swirl_cloud_aide.prom

# Purged non-kernel packages (e.g. rkhunter) and dpkg trigger caches count as
# package changes only when dpkg changed packages in the window; adding files
# under a purged package tree or changing caches with no dpkg activity stays a finding.
printf '%s\n' \
  '2026-12-14 22:53:18 purge rkhunter:all 1.4.6-13 <none>' \
  '2026-12-15 06:19:26 upgrade python3-foo:all 1.0 1.1' > "$STATE/dpkg.log"
printf '%s\n' 'Start timestamp: 2026-12-13 03:22:13 +0000 (AIDE 0.19.2)' > "$STATE/aide.log.0"
printf '%s\n' 'Start timestamp: 2026-12-20 03:10:26 +0000 (AIDE 0.19.2)' 'AIDE found differences between database and filesystem!!' '' \
  "$rule" 'Added entries:' "$rule" '' \
  'f++++++++++++++++: /var/lib/rkhunter/planted.sh' '' \
  "$rule" 'Removed entries:' "$rule" '' \
  'f-----------------: /var/lib/rkhunter/db/rkhunter.dat' \
  'f-----------------: /usr/share/rkhunter/scripts/check_modules.pl' \
  'f-----------------: /usr/share/doc/rkhunter/README' '' \
  "$rule" 'Changed entries:' "$rule" '' \
  'f   ...    .C...  : /etc/ld.so.cache' \
  'f   ...    .C...  : /var/lib/dpkg/alternatives/sudo' \
  'f   ...    .C...  : /var/lib/dpkg/arch-native' \
  'd   ...    .C...  : /var/lib/dpkg/triggers' \
  'f   ...    .C...  : /etc/ssh/sshd_config' '' > "$STATE/aide.log"
PATH="$STATE/bin:$PATH" python3 "$AIDE"
for expected in 'entries added 1' 'entries removed 0' 'entries changed 1' \
    'package_entries added 0' 'package_entries removed 3' 'package_entries changed 4'; do
    read -r kind change value <<< "$expected"
    [[ "$(metric swirl_cloud_aide.prom "swirl_cloud_aide_${kind}{change=\"$change\"}")" == "$value" ]] || \
        fail "AIDE purged/triggers $kind $change should be $value: $(cat "$METRICS_DIR/swirl_cloud_aide.prom")"
done
# With no dpkg activity in the window, /etc/ld.so.cache and dpkg triggers stay findings.
: > "$STATE/dpkg.log"
PATH="$STATE/bin:$PATH" python3 "$AIDE"
[[ "$(metric swirl_cloud_aide.prom 'swirl_cloud_aide_entries{change="changed"}')" == 5 ]] || \
    fail "Trigger caches should stay findings with no dpkg activity: $(cat "$METRICS_DIR/swirl_cloud_aide.prom")"

# The platform-files manifest itself counts as platform only alongside another valid
# platform entry and only while its permissions stay private (0600).
mkdir -p "$STATE/pf"
chmod 0700 "$STATE/pf"
printf 'ok\n' > "$units/manifest-check.service"
chmod 0644 "$units/manifest-check.service"
python3 -c "$PLATFORM_FILES_RECORDER" path "$STATE/platform-files" "$units/manifest-check.service"
chmod 0600 "$STATE/platform-files"
printf '%s\n' 'Start timestamp: 2026-12-20 03:10:26 +0000 (AIDE 0.19.2)' 'AIDE found differences between database and filesystem!!' '' \
  "$rule" 'Added entries:' "$rule" '' "f++++++++++++++++: $units/manifest-check.service" '' \
  "$rule" 'Changed entries:' "$rule" '' "f   ...    .C...  : $STATE/platform-files" '' > "$STATE/aide.log"
PATH="$STATE/bin:$PATH" python3 "$AIDE"
[[ "$(metric swirl_cloud_aide.prom 'swirl_cloud_aide_entries{change="changed"}')" == 0 && \
   "$(metric swirl_cloud_aide.prom 'swirl_cloud_aide_platform_entries{change="changed"}')" == 1 ]] || \
    fail "Private platform manifest alongside valid platform entry should classify as platform: $(cat "$METRICS_DIR/swirl_cloud_aide.prom")"
# If only the manifest changed (no other platform entry), it stays a finding.
printf '%s\n' 'Start timestamp: 2026-12-20 03:10:26 +0000 (AIDE 0.19.2)' 'AIDE found differences between database and filesystem!!' '' \
  "$rule" 'Changed entries:' "$rule" '' "f   ...    .C...  : $STATE/platform-files" '' > "$STATE/aide.log"
PATH="$STATE/bin:$PATH" python3 "$AIDE"
[[ "$(metric swirl_cloud_aide.prom 'swirl_cloud_aide_entries{change="changed"}')" == 1 ]] || \
    fail "Standalone manifest edit should remain a finding: $(cat "$METRICS_DIR/swirl_cloud_aide.prom")"
check swirl_cloud_aide.prom

printf '[PASS] Host metrics scripts\n'
