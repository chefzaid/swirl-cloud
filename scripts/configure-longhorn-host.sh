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
CONFIG_SOURCE="$SCRIPT_DIR/../config/host/multipath-longhorn.conf"
CONFIG_TARGET="/etc/multipath.conf"

[[ -f "$CONFIG_SOURCE" ]] || { echo "Missing $CONFIG_SOURCE" >&2; exit 1; }

if command -v multipathd >/dev/null 2>&1; then
  sudo install -o root -g root -m 0644 "$CONFIG_SOURCE" "$CONFIG_TARGET"
  record_platform_files "$CONFIG_TARGET"
  sudo systemctl reload multipathd 2>/dev/null || sudo multipathd reconfigure
fi

# Encrypted volumes (StorageClass longhorn-encrypted) use dm-crypt.
echo dm_crypt | sudo tee /etc/modules-load.d/swirl-cloud-longhorn.conf >/dev/null
record_platform_files /etc/modules-load.d/swirl-cloud-longhorn.conf
sudo modprobe dm_crypt
command -v cryptsetup >/dev/null 2>&1 || echo "Install cryptsetup before using encrypted Longhorn volumes." >&2
echo "Longhorn host storage prerequisites configured."
