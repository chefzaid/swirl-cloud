#!/usr/bin/env bash
# Schedule the monthly non-production pod-loss game-day drill (TODO §38).
#
#   scripts/configure-game-day-schedule.sh [--namespace apps-int] [--timeout 300] [--run-now]
#
# Installs game-day.py, its helper libraries and config/control-calendar.yaml
# under /usr/local/lib/swirl-cloud/game-day, writes /etc/swirl-cloud/game-day.env,
# and enables swirl-cloud-game-day.timer so a non-production pod-loss drill runs
# monthly and records results in the platform reports and control calendar.
set -Eeuo pipefail

usage() { sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; }
NAMESPACE="apps-int"
TIMEOUT="300"
RUN_NOW=false
while (( $# )); do
  case "$1" in
    --namespace)
      [[ $# -ge 2 ]] || { echo "ERROR: --namespace requires a value." >&2; exit 2; }
      NAMESPACE="$2"; shift 2 ;;
    --timeout)
      [[ $# -ge 2 ]] || { echo "ERROR: --timeout requires a value." >&2; exit 2; }
      TIMEOUT="$2"; shift 2 ;;
    --run-now) RUN_NOW=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

fail() { echo "ERROR: $*" >&2; exit 1; }
[[ "$NAMESPACE" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || fail "Invalid namespace: $NAMESPACE"
case "$NAMESPACE" in
  apps|prod|infra|corp|kube-system|kube-public|kube-node-lease|longhorn-system|cnpg-system|host-agents)
    fail "Refusing namespace $NAMESPACE: scheduled game days run strictly outside production and platform namespaces."
    ;;
esac
[[ "$TIMEOUT" =~ ^[1-9][0-9]*$ ]] || fail "Invalid --timeout: $TIMEOUT (must be a positive integer)"

if [[ $EUID -ne 0 ]]; then
  command -v sudo >/dev/null 2>&1 || fail "sudo is required to schedule game days."
  reexec_args=(--namespace "$NAMESPACE" --timeout "$TIMEOUT")
  [[ "$RUN_NOW" == true ]] && reexec_args+=(--run-now)
  exec sudo -- "$0" "${reexec_args[@]}"
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB_DIR="${SWIRL_LIB_DIR:-/usr/local/lib/swirl-cloud}"
ETC_DIR="${SWIRL_ETC_DIR:-/etc/swirl-cloud}"
UNIT_DIR="${SWIRL_UNIT_DIR:-/etc/systemd/system}"
UNIT=swirl-cloud-game-day

# shellcheck source=scripts/lib/platform-files.sh
source "$REPO_ROOT/scripts/lib/platform-files.sh"
for cmd in systemctl python3 install; do
  command -v "$cmd" >/dev/null 2>&1 || fail "$cmd is required to schedule game days."
done
for file in scripts/game-day.py scripts/lib/elastic_shell.py scripts/lib/duties.py \
  config/control-calendar.yaml "config/host/$UNIT.service" "config/host/$UNIT.timer"; do
  [[ -f "$REPO_ROOT/$file" ]] || fail "$REPO_ROOT/$file is missing."
done

install -d -o root -g root -m 0755 "$LIB_DIR" "$UNIT_DIR"
install -d -o root -g root -m 0700 "$ETC_DIR"
copy="$(mktemp -d "$LIB_DIR/.game-day.XXXXXX")"
trap 'rm -rf -- "$copy"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
install -d -m 0755 "$copy/scripts/lib" "$copy/config"
install -m 0644 "$REPO_ROOT/scripts/game-day.py" "$copy/scripts/game-day.py"
install -m 0644 "$REPO_ROOT/scripts/lib/elastic_shell.py" "$REPO_ROOT/scripts/lib/duties.py" "$copy/scripts/lib/"
install -m 0644 "$REPO_ROOT/config/control-calendar.yaml" "$copy/config/control-calendar.yaml"
chmod 0755 "$copy"
rm -rf -- "$LIB_DIR/game-day.previous"
[[ ! -d "$LIB_DIR/game-day" ]] || mv "$LIB_DIR/game-day" "$LIB_DIR/game-day.previous"
mv "$copy" "$LIB_DIR/game-day"
rm -rf -- "$LIB_DIR/game-day.previous"
trap - EXIT HUP INT TERM

umask 077
[[ ! -L "$ETC_DIR/game-day.env" ]] || fail "Refusing symlinked game-day configuration file: $ETC_DIR/game-day.env"
env_tmp="$(mktemp "$ETC_DIR/.game-day.env.XXXXXX")"
trap 'rm -f -- "${env_tmp:-}"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
cat > "$env_tmp" <<EOF
GAME_DAY_NAMESPACE=$NAMESPACE
GAME_DAY_TIMEOUT=$TIMEOUT
EOF
chmod 0600 "$env_tmp"
mv -f "$env_tmp" "$ETC_DIR/game-day.env"
env_tmp=""
trap - EXIT HUP INT TERM

for unit in "$UNIT.service" "$UNIT.timer"; do
  install -o root -g root -m 0644 "$REPO_ROOT/config/host/$unit" "$UNIT_DIR/$unit"
done
systemctl daemon-reload
systemctl enable --now "$UNIT.timer" >/dev/null

# For AIDE's weekly report: register platform-managed files.
record_platform_tree "$LIB_DIR/game-day"
record_platform_files \
  "$LIB_DIR" \
  "$ETC_DIR/game-day.env" \
  "$UNIT_DIR/$UNIT.service" \
  "$UNIT_DIR/$UNIT.timer" \
  "$UNIT_DIR/timers.target.wants/$UNIT.timer"

echo "Monthly non-production pod-loss game day scheduled for namespace $NAMESPACE ($UNIT.timer)."
if [[ "$RUN_NOW" == true ]]; then
  systemctl start "$UNIT.service" || fail "game-day drill failed; see: journalctl -u $UNIT.service"
fi
