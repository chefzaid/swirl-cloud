#!/usr/bin/env bash
# Rotate the K3s server token (the join token) on a single-server cluster (TODO
# §46, rotation of the cluster's own keys):
#
#   scripts/rotate-k3s-token.sh               # checks and prints the plan
#   scripts/rotate-k3s-token.sh --yes [--skip-backup]
#
# `k3s token rotate` (K3s v1.36, pkg/server/handlers/token.go) replaces the
# server and agent passwords, rewrites /var/lib/rancher/k3s/server/token and
# re-encrypts the bootstrap data with the new token; every node that was started
# with the old token must then be restarted with the new one. On a single server
# installed without a token in its configuration (as install-control-plane.sh
# installs it) that is one restart, reading the new token file. Joined servers
# and agents keep the old token in their own service configuration, so a
# cluster with more than one node, or a server whose configuration passes a
# token, is refused until that path is built and rehearsed.
#
# Archives taken before keep the old token beside their datastore, which is what
# restoring them needs; export a new recovery kit afterwards.
set -euo pipefail
set +x
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_DIR="${SWIRL_STATE_DIR:-/var/lib/swirl-cloud}"
K3S_DATA_DIR="${K3S_DATA_DIR:-/var/lib/rancher/k3s}"
K3S_CONFIG_ROOT="${K3S_CONFIG_ROOT:-/etc/rancher/k3s}"
K3S_UNIT_DIR="${K3S_UNIT_DIR:-/etc/systemd/system}"
error() { echo "[ERROR] $*" >&2; exit 1; }
info() { echo "[INFO] $*"; }
usage() { sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; }

YES=false
SKIP_BACKUP=false
for argument in "$@"; do
    case "$argument" in
        --yes) YES=true ;;
        --skip-backup) SKIP_BACKUP=true ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done
for command in k3s kubectl jq python3 systemctl sha256sum; do
    command -v "$command" >/dev/null 2>&1 || error "$command is required"
done

nodes="$(kubectl --request-timeout=10s get nodes -o json)"
count="$(jq '.items | length' <<< "$nodes")"
(( count == 1 )) || error "This cluster has $count nodes; each joined node keeps the old token in its own configuration, and rotating with them is not supported yet"
name="$(jq -r '.items[0].metadata.name' <<< "$nodes")"
jq -e '.items[0].metadata.labels | has("node-role.kubernetes.io/control-plane") or has("node-role.kubernetes.io/master")' <<< "$nodes" >/dev/null || \
    error "Run on the control plane"
sudo test -s "$K3S_DATA_DIR/server/token" || error "$K3S_DATA_DIR/server/token is missing; run on the control plane"

# A token in the server's own configuration would be the old one at the restart.
for file in "$K3S_UNIT_DIR/k3s.service.env" "$K3S_UNIT_DIR/k3s.service"; do
    if sudo test -f "$file" && sudo grep -Eq '(^|[[:space:]"'\''])(K3S_TOKEN(_FILE)?=|K3S_AGENT_TOKEN(_FILE)?=|--token([=[:space:]"'\'']|-file)|--agent-token)' "$file"; then
        error "$file passes a K3s token; rotating it here is not supported yet"
    fi
done
while IFS= read -r file; do
    if sudo grep -Eq '^[[:space:]]*"?(token|token-file|agent-token|agent-token-file)"?[[:space:]]*:' "$file"; then
        error "$file sets a K3s token; rotating it here is not supported yet"
    fi
done < <({ sudo test -f "$K3S_CONFIG_ROOT/config.yaml" && echo "$K3S_CONFIG_ROOT/config.yaml"; } || true
         sudo find "$K3S_CONFIG_ROOT/config.yaml.d" -maxdepth 1 -type f -name '*.yaml' 2>/dev/null | LC_ALL=C sort || true)

if [[ "$YES" != true ]]; then
    echo "Plan for $name:"
    [[ "$SKIP_BACKUP" == true ]] || echo "  1. K3s backup (swirl-cloud-k3s-backup.service), which keeps the old token beside the datastore"
    echo "  2. sudo k3s token rotate (a new random token in $K3S_DATA_DIR/server/token)"
    echo "  3. restart K3s and wait for $name to be Ready"
    echo "Nothing changed. Rerun with --yes to rotate."
    exit 0
fi

if [[ "$SKIP_BACKUP" != true ]]; then
    systemctl cat swirl-cloud-k3s-backup.service >/dev/null 2>&1 || \
        error "swirl-cloud-k3s-backup.service is not installed (scripts/configure-k3s-backups.sh); rerun with --skip-backup only with a fresh backup in hand"
    info "Taking a K3s backup first"
    sudo systemctl start swirl-cloud-k3s-backup.service || error "The K3s backup failed; nothing was rotated"
fi

before="$(sudo sha256sum "$K3S_DATA_DIR/server/token" | cut -d' ' -f1)"
info "Rotating the K3s server token"
sudo k3s token rotate >/dev/null
after="$(sudo sha256sum "$K3S_DATA_DIR/server/token" | cut -d' ' -f1)"
[[ "$after" != "$before" ]] || error "The token file did not change; K3s was not restarted"
info "Restarting K3s on $name"
sudo systemctl restart k3s
for (( attempt = 0; attempt < ${SWIRL_READY_ATTEMPTS:-60}; attempt++ )); do
    if kubectl --request-timeout=10s get node "$name" -o json 2>/dev/null |
        jq -e 'any(.status.conditions[]?; .type == "Ready" and .status == "True")' >/dev/null; then
        break
    fi
    (( attempt + 1 < ${SWIRL_READY_ATTEMPTS:-60} )) || \
        error "$name is not Ready after the restart: read 'sudo journalctl -u k3s -n 200'; the old token is in the backup just taken"
    sleep "${SWIRL_POLL_SECONDS:-5}"
done

sudo install -d -m 0700 "$STATE_DIR/key-rotations"
! sudo test -L "$STATE_DIR/key-rotations/k3s-server-token" || error "Refusing symlinked rotation record: $STATE_DIR/key-rotations/k3s-server-token"
date -u +%Y-%m-%dT%H:%M:%SZ | sudo tee "$STATE_DIR/key-rotations/k3s-server-token" >/dev/null
python3 - "$SCRIPT_DIR/lib" <<'PY' || echo '[WARN] Not recorded in the control calendar; run ./install.sh --duty done cluster-key-rotation' >&2
import sys
sys.path.insert(0, sys.argv[1])
import duties
duties.record("cluster-key-rotation", "K3s server token rotated")
PY
info "Rotated. New nodes join with the new token ($K3S_DATA_DIR/server/token). Export a new recovery kit (scripts/export-recovery-kit.sh --separate-archives): older kits and archives hold the old token, which only restores their own datastore."
