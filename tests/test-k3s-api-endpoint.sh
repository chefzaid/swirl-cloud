#!/usr/bin/env bash
# Guard the floating Kubernetes API endpoint without a running cluster: a VIP
# that a node could own, a VIP held by a server whose API is down, multicast
# VRRP leaking onto the node network, and a certificate restart that would
# break the etcd majority; endpoint inputs and every control plane's SSH
# account are checked before the first change.
# Mocks are called from the sourced production helpers, which ShellCheck 0.10
# reports as SC2317 and 0.11 as SC2329.
# The mocks also shadow commands the sourced helpers run through sudo (SC2032).
# shellcheck disable=SC2317,SC2329,SC2032
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../scripts" && pwd)"
# shellcheck source=../scripts/lib/network.sh
source "$SCRIPT_DIR/lib/network.sh"
# shellcheck source=../scripts/configure-k3s-api-endpoint.sh
source "$SCRIPT_DIR/configure-k3s-api-endpoint.sh"
# shellcheck source=../scripts/lib/control-plane-restart.sh
source "$SCRIPT_DIR/lib/control-plane-restart.sh"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }

nodes='10.40.0.10,10.40.0.11,10.40.0.12'
validate_vip 10.40.0.5 10.40.0.0/24 "$nodes" >/dev/null || fail 'A free node-network address was rejected'
for vip in 10.40.0.11 10.41.0.5 10.40.0.0 10.40.0.255 100.70.0.5 203.0.113.5; do
    ! validate_vip "$vip" 10.40.0.0/24 "$nodes" >/dev/null || fail "Unsafe API VIP $vip was accepted"
done

config="$(render_keepalived_config cp-01 eno2 10.40.0.10 10.40.0.5 24 10.40.0.11,10.40.0.12)"
peers="$(awk '/unicast_peer \{/ {inside=1; next} inside && /\}/ {inside=0} inside {print $1}' <<< "$config" | paste -sd, -)"
[[ "$peers" == 10.40.0.11,10.40.0.12 ]] || fail "VRRP peers are wrong: $peers"
grep -qx '    unicast_fault_no_peer' <<< "$config" || fail 'A peerless instance could fall back to multicast VRRP'
if ! grep -qx '        k3s_api_ready' <<< "$config" || ! grep -Fq "script \"$READY_CHECK\"" <<< "$config"; then
    fail 'The VIP is not gated on the local API readiness check'
fi
grep -qx '        10.40.0.5/24 dev eno2' <<< "$config" || fail 'The VIP is not bound to the private interface'
for vip in 10.40.0.5 192.168.255.254 172.16.0.255; do
    id="$(vrrp_router_id "$vip")"
    (( id >= 1 && id <= 255 )) || fail "VRRP router ID $id for $vip is outside 1-255"
done

# Three control planes; cp-02 has stopped renewing its lease. Restarting cp-03
# would leave a single fresh member, so the certificate restart must be refused.
now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
stale="$(date -u -d '-10 minutes' +%Y-%m-%dT%H:%M:%SZ)"
node() { printf '{"metadata":{"name":"%s","uid":"u-%s","labels":{"node-role.kubernetes.io/control-plane":"true"}},"status":{"conditions":[{"type":"Ready","status":"%s"}]}}' "$1" "$1" "$2"; }
lease() { printf '{"metadata":{"name":"%s","ownerReferences":[{"kind":"Node","uid":"u-%s"}]},"spec":{"holderIdentity":"%s","renewTime":"%s"}}' "$1" "$1" "$1" "$2"; }
MOCK_NODES="{\"items\":[$(node cp-01 True),$(node cp-02 True),$(node cp-03 True)]}"
MOCK_LEASES="{\"items\":[$(lease cp-01 "$now"),$(lease cp-02 "$stale"),$(lease cp-03 "$now")]}"
kubectl() {
    case "$*" in
        *'get nodes'*) printf '%s\n' "$MOCK_NODES" ;;
        *'get leases'*) printf '%s\n' "$MOCK_LEASES" ;;
        *) return 1 ;;
    esac
}
fresh_majority '' 2>/dev/null || fail 'Two fresh members of three are a majority'
! fresh_majority cp-03 2>/dev/null || fail 'A restart that leaves one fresh member of three was allowed'
MOCK_LEASES="{\"items\":[$(lease cp-01 "$now"),$(lease cp-02 "$now"),$(lease cp-03 "$now")]}"
fresh_majority cp-03 2>/dev/null || fail 'A restart that keeps two fresh members was refused'
MOCK_NODES="{\"items\":[$(node cp-01 True),$(node cp-02 True)]}"
! fresh_majority '' 2>/dev/null || fail 'An even control-plane membership was accepted'

# apply_local checks its transport inputs before writing the certificate names:
# a refused endpoint leaves no SAN drop-in for the next K3s restart to pick up.
WRITES="$(mktemp)"
trap 'rm -f "$WRITES"' EXIT
systemctl() { [[ "$1" == cat ]]; }
write_sans() { echo "sans $1" >> "$WRITES"; }
install_content() { echo "install $1" >> "$WRITES"; cat > /dev/null; }
sudo() { echo "sudo $*" >> "$WRITES"; }
apply_refused() {
    local message="$1"; shift
    : > "$WRITES"
    if output="$( (apply_local "$@") 2>&1)"; then fail "apply_local accepted: $*"; fi
    grep -q -- "$message" <<< "$output" || fail "Expected '$message' for $*: $output"
    [[ ! -s "$WRITES" ]] || fail "apply_local wrote before refusing $*: $(cat "$WRITES")"
}
interface_owning_ip() { echo tailscale0; }
tailscale() { echo "1.80.0"; }
apply_refused 'cannot host Services' --transport tailscale --address 100.100.1.1 --service svc:k3s-api --private-ip 100.64.0.3
apply_refused 'Invalid Tailscale Service name' --transport tailscale --address 100.100.1.1 --service bad --private-ip 100.64.0.3
apply_refused 'cannot use tailscale0' --transport vrack --address 10.40.0.5 --private-ip 100.64.0.3
interface_owning_ip() { echo eno2; }
connected_ipv4_cidr() { echo 10.40.0.0/24; }
apply_refused 'outside eno2' --transport lan --address 10.41.0.5 --private-ip 10.40.0.10
apply_refused 'require the node address on tailscale0' --transport tailscale --address 100.100.1.1 --service svc:k3s-api --private-ip 10.40.0.10
apply_refused 'Unknown transport' --transport wireguard --address 10.40.0.5 --private-ip 10.40.0.10

# Every control plane's SSH account (its recorded one, else the default) is
# checked before the loops in the endpoint, HA and Vault recovery scripts
# change the first host.
# shellcheck source=../scripts/lib/control-plane-access.sh
source "$SCRIPT_DIR/lib/control-plane-access.sh"
member() { printf '{"metadata":{"name":"%s","labels":{"node-role.kubernetes.io/control-plane":"true"},"annotations":%s},"status":{"addresses":[{"type":"InternalIP","address":"%s"}]}}' "$1" "$3" "$2"; }
cp_nodes="{\"items\":[$(member cp-1 10.40.0.10 '{}'),$(member cp-2 10.40.0.11 '{"node.swirl-cloud.io/ssh-user":"ubuntu"}'),$(member cp-3 10.40.0.12 '{}')]}"
control_plane_invalid_account "$cp_nodes" 10.40.0.12 ops >/dev/null || fail 'Valid SSH accounts were refused'
[[ "$(control_plane_invalid_account "$cp_nodes" 10.40.0.12 'ops@corp' || true)" == cp-1 ]] || fail 'An invalid default account was accepted'
control_plane_invalid_account "$cp_nodes" 10.40.0.10 ops >/dev/null || fail 'The local control plane was checked for an SSH account'
cp_nodes="{\"items\":[$(member cp-1 10.40.0.10 '{}'),$(member cp-2 10.40.0.11 '{"node.swirl-cloud.io/ssh-user":"bad user"}')]}"
[[ "$(control_plane_invalid_account "$cp_nodes" 10.40.0.10 ops || true)" == cp-2 ]] || fail 'An invalid recorded account was accepted'
for script in configure-k3s-api-endpoint.sh configure-ha-control-planes.sh sync-vault-recovery.sh; do
    check="$(grep -n 'control_plane_invalid_account "\$nodes"' "$SCRIPT_DIR/$script" | cut -d: -f1 || true)"
    loop="$(grep -n 'target_user="\$account"' "$SCRIPT_DIR/$script" | cut -d: -f1 || true)"
    if [[ -z "$check" || -z "$loop" ]] || (( check > loop )); then
        fail "$script does not check every SSH account before its loop"
    fi
    first_change="$(grep -n -E 'sudo systemctl restart k3s|apply_local "|sudo jq -j' "$SCRIPT_DIR/$script" | head -n 1 | cut -d: -f1)"
    (( check < first_change )) || fail "$script changes a host before checking the SSH accounts"
done

printf '[PASS] API VIP placement, health-gated unicast VRRP and etcd-majority restart guard, inputs checked before changes\n'
