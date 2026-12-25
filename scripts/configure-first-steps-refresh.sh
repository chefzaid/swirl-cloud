#!/usr/bin/env bash
# Refresh the first steps the portal shows administrators once a day.
#
#   scripts/configure-first-steps-refresh.sh [--run-now]
#
# Installs verify-platform.py and the libraries it imports under
# /usr/local/lib/swirl-cloud/first-steps, and swirl-cloud-first-steps.service and
# .timer, which run `verify-platform.py --first-steps` as root each day and
# rewrite the ConfigMap infra/swirl-cloud-first-steps. A step done since the last
# ./install.sh --status (recovery kit, off-site backups, a second administrator
# added in Keycloak) thus leaves the portal within a day; export-recovery-kit.sh
# and configure-k3s-backups.sh start the service at once. Run on the control
# plane that holds the recovery kit and backup settings; reruns replace the copy
# and the units. --run-now refreshes the list before returning.
set -Eeuo pipefail

usage() { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; }
RUN_NOW=false
for argument in "$@"; do
  case "$argument" in
    --run-now) RUN_NOW=true ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  command -v sudo >/dev/null 2>&1 || { echo "sudo is required to schedule the first-steps refresh." >&2; exit 1; }
  exec sudo -- "$0" "$@"
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB_DIR="${SWIRL_LIB_DIR:-/usr/local/lib/swirl-cloud}"
UNIT_DIR="${SWIRL_UNIT_DIR:-/etc/systemd/system}"
UNIT=swirl-cloud-first-steps

fail() { echo "ERROR: $*" >&2; exit 1; }
# shellcheck source=scripts/lib/platform-files.sh
source "$REPO_ROOT/scripts/lib/platform-files.sh"
for command in systemctl python3 install; do
  command -v "$command" >/dev/null 2>&1 || fail "$command is required to schedule the first-steps refresh."
done
for file in scripts/verify-platform.py scripts/lib/console_i18n.py scripts/lib/keycloak_admin.py scripts/lib/longhorn_space.py \
  scripts/lib/platform-files.sh "config/host/$UNIT.service" "config/host/$UNIT.timer"; do
  [[ -f "$REPO_ROOT/$file" ]] || fail "$REPO_ROOT/$file is missing."
done

# A fresh copy beside the old one, swapped in, so a removed file does not linger
# and the timer never runs a half-written copy.
install -d -o root -g root -m 0755 "$LIB_DIR"
copy="$(mktemp -d "$LIB_DIR/.first-steps.XXXXXX")"
trap 'rm -rf -- "$copy"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
install -d -m 0755 "$copy/scripts/lib/i18n"
install -m 0644 "$REPO_ROOT/scripts/verify-platform.py" "$copy/scripts/verify-platform.py"
install -m 0644 "$REPO_ROOT/scripts/lib/console_i18n.py" "$REPO_ROOT/scripts/lib/keycloak_admin.py" "$REPO_ROOT/scripts/lib/longhorn_space.py" "$copy/scripts/lib/"
install -m 0644 "$REPO_ROOT"/scripts/lib/i18n/*.tsv "$copy/scripts/lib/i18n/"
chmod 0755 "$copy"
rm -rf -- "$LIB_DIR/first-steps.previous"
[[ ! -d "$LIB_DIR/first-steps" ]] || mv "$LIB_DIR/first-steps" "$LIB_DIR/first-steps.previous"
mv "$copy" "$LIB_DIR/first-steps"
rm -rf -- "$LIB_DIR/first-steps.previous"
trap - EXIT HUP INT TERM

for unit in "$UNIT.service" "$UNIT.timer"; do
  install -o root -g root -m 0644 "$REPO_ROOT/config/host/$unit" "$UNIT_DIR/$unit"
done
systemctl daemon-reload
systemctl enable --now "$UNIT.timer" >/dev/null
# For AIDE's weekly report: what this setup installed is the platform's own.
record_platform_tree "$LIB_DIR/first-steps"
record_platform_files "$LIB_DIR" "$UNIT_DIR/$UNIT.service" "$UNIT_DIR/$UNIT.timer" "$UNIT_DIR/timers.target.wants/$UNIT.timer"
echo "The portal's first steps are refreshed daily (timer $UNIT.timer)."
if [[ "$RUN_NOW" == true ]]; then
  systemctl start "$UNIT.service" || fail "the refresh failed; see: journalctl -u $UNIT.service"
fi
