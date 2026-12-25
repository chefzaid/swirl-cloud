#!/usr/bin/env bash
# Rotate the key K3s encrypts Kubernetes Secrets with (TODO §46, rotation of the
# cluster's own keys), on a control plane:
#
#   scripts/rotate-k3s-secrets-key.sh            # checks and prints the plan
#   scripts/rotate-k3s-secrets-key.sh --yes      # rotates
#     [--skip-backup] [--timeout SECONDS]
#     [--node-network-cidr CIDR --control-plane-ip IP --ssh-user USER --ssh-port PORT --identity-file FILE]  (HA)
#
# K3s's own procedure (k3s-io/docs, cli/secrets-encrypt.md): `k3s secrets-encrypt
# rotate-keys` on one server, wait for the stage reencrypt_finished (about five
# Secrets a second), then, with several servers, restart K3s on this one and then
# on each other one in turn. A rotation done out of order can leave the cluster
# unable to read its Secrets, so this script refuses unless encryption is on, no
# rotation is under way and every server holds the same keys, and takes a K3s
# backup first. Archives and recovery kits made before keep the previous key,
# which still decrypts their own datastore; export a new recovery kit after.
set -euo pipefail
set +x
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_DIR="${SWIRL_STATE_DIR:-/var/lib/swirl-cloud}"
error() { echo "[ERROR] $*" >&2; exit 1; }
info() { echo "[INFO] $*"; }

usage() { sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; }

YES=false
SKIP_BACKUP=false
TIMEOUT=1800
CIDR="${K3S_NODE_NETWORK_CIDR:-}"
SOURCE_IP="${K3S_PRIVATE_ADDRESS:-}"
ACCOUNT="${K3S_NODE_SSH_USER:-${USER:-}}"
PORT="${K3S_NODE_SSH_PORT:-22}"
IDENTITY="${K3S_NODE_SSH_IDENTITY_FILE:-${K3S_NODE_IDENTITY_FILE:-}}"
while (( $# )); do
    case "$1" in
        --yes) YES=true; shift ;;
        --skip-backup) SKIP_BACKUP=true; shift ;;
        -h|--help) usage; exit 0 ;;
        --timeout|--node-network-cidr|--control-plane-ip|--ssh-user|--ssh-port|--identity-file)
            (( $# >= 2 )) || error "Missing value for $1"
            case "$1" in
                --timeout) TIMEOUT="$2" ;; --node-network-cidr) CIDR="$2" ;; --control-plane-ip) SOURCE_IP="$2" ;;
                --ssh-user) ACCOUNT="$2" ;; --ssh-port) PORT="$2" ;; --identity-file) IDENTITY="$2" ;;
            esac
            shift 2 ;;
        *) usage >&2; exit 2 ;;
    esac
done
[[ "$TIMEOUT" =~ ^[0-9]+$ && "$TIMEOUT" -ge 60 ]] || error "--timeout must be at least 60 seconds"
for command in k3s kubectl jq python3 systemctl; do
    command -v "$command" >/dev/null 2>&1 || error "$command is required"
done

encryption_status() { sudo k3s secrets-encrypt status; }
field() { sed -n "s/^$1: //p" <<< "$2" | head -n 1; }

# Encryption on, no rotation half done, every server with the same keys.
check_status() {
    local status="$1" stage hashes
    [[ "$(field 'Encryption Status' "$status")" == Enabled ]] || error "Secrets encryption is not enabled: $(field 'Encryption Status' "$status")"
    stage="$(field 'Current Rotation Stage' "$status")"
    [[ "$stage" == start || "$stage" == reencrypt_finished ]] || \
        error "A key change is under way (stage: ${stage:-unknown}); finish it as K3s documents before rotating again"
    hashes="$(field 'Server Encryption Hashes' "$status")"
    [[ -z "$hashes" || "$hashes" == "All hashes match" ]] || error "The servers do not hold the same encryption keys: $hashes"
}

nodes="$(kubectl --request-timeout=10s get nodes -o json)"
control_planes="$(jq '[.items[] | select(.metadata.labels | has("node-role.kubernetes.io/control-plane") or has("node-role.kubernetes.io/master"))] | length' <<< "$nodes")"
(( control_planes >= 1 )) || error "No control plane found"
status="$(encryption_status)" || error "Cannot read the encryption status (sudo k3s secrets-encrypt status)"
check_status "$status"
if (( control_planes > 1 )); then
    # shellcheck source=lib/network.sh
    source "$SCRIPT_DIR/lib/network.sh"
    # shellcheck source=lib/control-plane-access.sh
    source "$SCRIPT_DIR/lib/control-plane-access.sh"
    # shellcheck source=lib/control-plane-restart.sh
    source "$SCRIPT_DIR/lib/control-plane-restart.sh"
    [[ "$PORT" =~ ^[0-9]+$ && "$PORT" -ge 1 && "$PORT" -le 65535 ]] || error "Invalid SSH port"
    [[ -z "$IDENTITY" || -f "$IDENTITY" ]] || error "SSH identity file is missing"
    addresses="$(control_plane_private_ips "$nodes" "$CIDR")" || error "Control planes require verified private InternalIPs (--node-network-cidr)"
    control_plane_address_member "$addresses" "$SOURCE_IP" || error "Run from a verified control-plane private address (--control-plane-ip)"
    [[ -n "$(interface_owning_ip "$SOURCE_IP")" ]] || error "Source address is not local"
    # Every control plane's SSH account is checked before the keys change.
    invalid="$(control_plane_invalid_account "$nodes" "$SOURCE_IP" "$ACCOUNT")" || error "Invalid SSH account for control plane $invalid"
    FLEET_MEMBERSHIP="$(jq -c '[.items[] | select(.metadata.labels | has("node-role.kubernetes.io/control-plane") or has("node-role.kubernetes.io/master")) | {key:.metadata.name,value:.metadata.uid}] | from_entries' <<< "$nodes")"
    export FLEET_MEMBERSHIP
    fresh_majority '' || error "Every control plane must be Ready before a rotation"
fi

if [[ "$YES" != true ]]; then
    echo "Plan for $control_planes control plane(s):"
    [[ "$SKIP_BACKUP" == true ]] || echo "  1. K3s backup (swirl-cloud-k3s-backup.service)"
    echo "  2. sudo k3s secrets-encrypt rotate-keys, then wait for reencrypt_finished (up to $TIMEOUT s)"
    (( control_planes == 1 )) || echo "  3. restart K3s on this server, then on each other control plane in turn"
    echo "Nothing changed. Rerun with --yes to rotate."
    exit 0
fi

if [[ "$SKIP_BACKUP" != true ]]; then
    systemctl cat swirl-cloud-k3s-backup.service >/dev/null 2>&1 || \
        error "swirl-cloud-k3s-backup.service is not installed (scripts/configure-k3s-backups.sh); rerun with --skip-backup only with a fresh backup in hand"
    info "Taking a K3s backup first"
    sudo systemctl start swirl-cloud-k3s-backup.service || error "The K3s backup failed; nothing was rotated"
fi

info "Rotating the secrets-encryption key"
sudo k3s secrets-encrypt rotate-keys >/dev/null
deadline=$(( $(date +%s) + TIMEOUT ))
while :; do
    status="$(encryption_status)" || status=""
    [[ "$(field 'Current Rotation Stage' "$status")" == reencrypt_finished ]] && break
    (( $(date +%s) < deadline )) || \
        error "Re-encryption has not finished after $TIMEOUT s; do not restart K3s. Follow it with 'sudo journalctl -u k3s -f' and 'sudo k3s secrets-encrypt status'"
    sleep "${SWIRL_POLL_SECONDS:-5}"
done
info "Every Secret is encrypted with the new key"

if (( control_planes > 1 )); then
    ssh_options=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -p "$PORT")
    [[ -z "$IDENTITY" ]] || ssh_options+=(-i "$IDENTITY")
    # This server first, then the others, never dropping the etcd majority.
    while IFS=$'\t' read -r name address uid recorded_user; do
        [[ -n "$name" ]] || continue
        control_plane_address_member "$addresses" "$address" || error "Target is not a verified control plane"
        current="$(kubectl --request-timeout=10s get node "$name" -o json)"
        jq -e --arg uid "$uid" --arg address "$address" '.metadata.uid == $uid and any(.status.addresses[]?; .type == "InternalIP" and .address == $address)' <<< "$current" >/dev/null || \
            error "Control-plane UID or address changed"
        fresh_majority "$name" || error "Restarting $name would drop the etcd majority"
        started="$(date -u +%s)"
        info "Restarting K3s on $name"
        if [[ "$address" == "$SOURCE_IP" ]]; then
            sudo systemctl restart k3s
        else
            target_user="$ACCOUNT"; [[ "$recorded_user" == - ]] || target_user="$recorded_user"
            [[ "$target_user" =~ ^[A-Za-z_][A-Za-z0-9_.-]*\$?$ ]] || error "Invalid SSH account"
            connection="$(ssh -n "${ssh_options[@]}" "$target_user@$address" 'sudo -n true && printf "%s" "$SSH_CONNECTION"')"
            read -r actual_source _ actual_target actual_port <<< "$connection"
            [[ "$actual_source" == "$SOURCE_IP" && "$actual_target" == "$address" && "$actual_port" == "$PORT" ]] || error "Private SSH identity mismatch"
            ssh -n "${ssh_options[@]}" "$target_user@$address" 'sudo -n systemctl restart k3s'
        fi
        wait_fresh_ready "$name" "$uid" "$started" || error "Control plane $name has not returned with a fresh Ready heartbeat"
        fresh_majority '' || error "The etcd majority is not fresh after restarting $name"
    done < <(jq -r --arg local "$SOURCE_IP" '[.items[] |
        select((.metadata.labels | has("node-role.kubernetes.io/control-plane")) or (.metadata.labels | has("node-role.kubernetes.io/master"))) |
        [.metadata.name, ([.status.addresses[] | select(.type == "InternalIP") | .address][0]), .metadata.uid,
         (.metadata.annotations["node.swirl-cloud.io/ssh-user"] // "-")]] |
        sort_by(.[1] != $local)[] | @tsv' <<< "$nodes")
fi

status="$(encryption_status)" || error "Cannot read the encryption status after the rotation"
check_status "$status"
[[ "$(field 'Current Rotation Stage' "$status")" == reencrypt_finished ]] || error "The rotation did not finish"
sudo install -d -m 0700 "$STATE_DIR/key-rotations"
! sudo test -L "$STATE_DIR/key-rotations/k3s-secrets-encryption" || error "Refusing symlinked rotation record: $STATE_DIR/key-rotations/k3s-secrets-encryption"
date -u +%Y-%m-%dT%H:%M:%SZ | sudo tee "$STATE_DIR/key-rotations/k3s-secrets-encryption" >/dev/null
python3 - "$SCRIPT_DIR/lib" <<'PY' || echo '[WARN] Not recorded in the control calendar; run ./install.sh --duty done cluster-key-rotation' >&2
import sys
sys.path.insert(0, sys.argv[1])
import duties
duties.record("cluster-key-rotation", "K3s secrets-encryption key rotated")
PY
info "Rotated. Export a new recovery kit (scripts/export-recovery-kit.sh --separate-archives): older kits and archives hold the previous key, which still reads their own datastore only."
