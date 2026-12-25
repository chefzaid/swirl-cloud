#!/usr/bin/env bash
# Install and enable the weekly staggered K3s embedded-etcd defragmentation
# timer on a control plane (TODO §46). Safe on single-node SQLite hosts (the
# runner is a clean no-op when embedded etcd is absent).
#
#   scripts/configure-etcd-defrag.sh [--run-now]
set -Eeuo pipefail

RUN_NOW=false
for arg in "$@"; do
  case "$arg" in
    --run-now) RUN_NOW=true ;;
    -h|--help)
      sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  command -v sudo >/dev/null 2>&1 || { echo "sudo is required to configure etcd defragmentation." >&2; exit 1; }
  exec sudo -- "$0" "$@"
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SBIN_DIR="${SWIRL_SBIN_DIR:-/usr/local/sbin}"
UNIT_DIR="${SWIRL_UNIT_DIR:-/etc/systemd/system}"
UNIT=swirl-cloud-etcd-defrag

fail() { echo "ERROR: $*" >&2; exit 1; }
# shellcheck source=scripts/lib/platform-files.sh
source "$REPO_ROOT/scripts/lib/platform-files.sh"

for cmd in install systemctl; do
  command -v "$cmd" >/dev/null 2>&1 || fail "$cmd is required to configure etcd defragmentation."
done
for file in scripts/defrag-k3s-etcd.sh "config/host/$UNIT.service" "config/host/$UNIT.timer"; do
  [[ -f "$REPO_ROOT/$file" ]] || fail "$REPO_ROOT/$file is missing."
done

install -d -o root -g root -m 0755 "$SBIN_DIR" "$UNIT_DIR"
install -o root -g root -m 0750 "$REPO_ROOT/scripts/defrag-k3s-etcd.sh" "$SBIN_DIR/$UNIT"
install -o root -g root -m 0644 "$REPO_ROOT/config/host/$UNIT.service" "$UNIT_DIR/$UNIT.service"
install -o root -g root -m 0644 "$REPO_ROOT/config/host/$UNIT.timer" "$UNIT_DIR/$UNIT.timer"

systemctl daemon-reload
systemctl enable --now "$UNIT.timer" >/dev/null

# For AIDE's weekly report: register platform-managed files.
record_platform_files \
  "$SBIN_DIR/$UNIT" \
  "$UNIT_DIR/$UNIT.service" \
  "$UNIT_DIR/$UNIT.timer" \
  "$UNIT_DIR/timers.target.wants/$UNIT.timer"

echo "Weekly embedded-etcd defragmentation timer enabled ($UNIT.timer)."
if [[ "$RUN_NOW" == true ]]; then
  systemctl start "$UNIT.service" || fail "defragmentation service failed; see: journalctl -u $UNIT.service"
fi
