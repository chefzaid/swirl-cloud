#!/bin/bash
set -euo pipefail
# What this script writes on the host is recorded for AIDE's weekly report
# (lib/platform-files.sh, shipped beside it to other nodes).
if [[ -r "$(dirname "${BASH_SOURCE[0]}")/lib/platform-files.sh" ]]; then
    # shellcheck source=lib/platform-files.sh
    source "$(dirname "${BASH_SOURCE[0]}")/lib/platform-files.sh"
else
    record_platform_files() { echo "[WARN] lib/platform-files.sh is missing; AIDE will count these as findings: $*" >&2; }
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROFILE_SOURCE="$SCRIPT_DIR/../config/host/cri-containerd.apparmor.d"
PROFILE_TARGET="/etc/apparmor.d/cri-containerd.apparmor.d"

if [[ ! -r "$PROFILE_SOURCE" ]]; then
    echo "AppArmor profile not found: $PROFILE_SOURCE" >&2
    exit 1
fi

if ! command -v apparmor_parser >/dev/null 2>&1; then
    echo "AppArmor parser is not installed; skipping K3s profile configuration."
    exit 0
fi

if [[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || true)" != "Y" ]]; then
    echo "AppArmor is not enabled; skipping K3s profile configuration."
    exit 0
fi

# Parse without changing kernel policy before replacing the persisted profile.
sudo apparmor_parser -Q "$PROFILE_SOURCE"
sudo install -o root -g root -m 0644 "$PROFILE_SOURCE" "$PROFILE_TARGET"
record_platform_files "$PROFILE_TARGET"
sudo apparmor_parser -r -W "$PROFILE_TARGET"

echo "K3s runtime-default AppArmor profile installed and enforced."
