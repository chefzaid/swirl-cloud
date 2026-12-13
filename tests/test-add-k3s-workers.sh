#!/usr/bin/env bash
# scripts/add-k3s-workers.sh checks its whole node list before anything
# changes. Run on a stub control plane (kubectl, ip, ssh and the host
# configurators next to a copy of the scripts are stubs): a duplicate, an empty
# item, an address outside the node network or in Tailscale's range, or a count
# that does not match, is refused before the control plane's K3s network,
# firewall or datastore is touched and before any node is contacted; a valid
# list reaches the control-plane network step. Endpoint and network refusals
# happen before it too.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin" REPO="$STATE/repo"
mkdir -p "$BIN" "$REPO"
cp -a "$ROOT/scripts" "$ROOT/config" "$REPO/"
for helper in configure-k3s-control-plane-network configure-k3s-api-endpoint reconcile-cluster-topology \
              reconcile-control-plane-access configure-tailscale configure-ovh-vrack configure-longhorn-host \
              configure-k3s-registry-mirror configure-ha-control-planes; do
  printf '#!/usr/bin/env bash\necho "%s $*" >> "$CALLS"\n' "$helper" > "$REPO/scripts/$helper.sh"
  chmod +x "$REPO/scripts/$helper.sh"
done
# The installed identity: nothing beyond the environment.
cat > "$REPO/scripts/platform-identity.py" <<'STUB'
import sys
if "--discover" in sys.argv:
    print("{}")
STUB
cat > "$BIN/kubectl" <<'STUB'
#!/usr/bin/env bash
echo "kubectl $*" >> "$CALLS"
case "$*" in
  "cluster-info") exit 0 ;;
  "get nodes -o json")
    printf '%s' '{"items":[{"metadata":{"name":"cp1","labels":{"node-role.kubernetes.io/control-plane":"true"}},
      "spec":{},"status":{"addresses":[{"type":"InternalIP","address":"10.0.0.1"}]}}]}' ;;
  *"get configmap"*) exit 0 ;;
  *) exit 0 ;;
esac
STUB
cat > "$BIN/ip" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  "-4 -o address show scope global") echo "2: eno2    inet 10.0.0.1/24 scope global eno2" ;;
  "-4 route show default") echo "default via 51.0.0.1 dev eno1" ;;
  *) exit 0 ;;
esac
STUB
# Any contact with a node is recorded and fails, ending the run there.
for tool in ssh scp; do printf '#!/usr/bin/env bash\necho "%s $*" >> "$CALLS"\nexit 255\n' "$tool" > "$BIN/$tool"; done
# Never let a test touch the real host through sudo or ufw.
cat > "$BIN/sudo" <<'STUB'
#!/usr/bin/env bash
echo "sudo $*" >> "$CALLS"
case "${1:-}" in
  ufw|sed) exit 0 ;;
  test|cat) exit 1 ;;
  *) exit 0 ;;
esac
STUB
cat > "$BIN/ufw" <<'STUB'
#!/usr/bin/env bash
echo "ufw $*" >> "$CALLS"
exit 0
STUB
chmod +x "$BIN"/*

run() {
  rm -f "$STATE/calls"; touch "$STATE/calls"
  env PATH="$BIN:$PATH" CALLS="$STATE/calls" PLATFORM_DOMAIN=example.com KUBELET_MAX_PODS=110 K3S_JOIN_TOKEN=join-secret \
    HIGH_AVAILABILITY_ENABLED=false bash "$REPO/scripts/add-k3s-workers.sh" --transport lan --node-network-cidr 10.0.0.0/24 \
    --control-plane-schedulable preserve "$@" < /dev/null > "$STATE/out" 2>&1
}
untouched() {
  ! grep -Eq '^(configure-|reconcile-|ssh|scp|sudo ufw|sudo sed|ufw)' "$STATE/calls" || fail "$1 changed the control plane or contacted a node: $(cat "$STATE/calls")"
}
refused() {
  local message="$1"; shift
  if run "$@"; then fail "Accepted: $*"; fi
  grep -q -- "$message" "$STATE/out" || fail "Expected '$message' for $*: $(cat "$STATE/out")"
  untouched "$*"
}

refused 'Duplicate enrollment host: 10.0.0.12' --worker-ips "10.0.0.12, 10.0.0.12"
refused 'Worker IP 10.1.0.5 is outside 10.0.0.0/24' --worker-ips "10.0.0.12,10.1.0.5"
refused 'must be an RFC1918 IPv4 literal: 100.64.0.5' --worker-ips "10.0.0.12,100.64.0.5"
refused 'must be an RFC1918 IPv4 literal: worker-3' --worker-ips "10.0.0.12,worker-3"
refused 'host list contains an empty item' --worker-ips "10.0.0.12,,10.0.0.13"
refused 'must contain exactly 3 entries' --worker-ips "10.0.0.12,10.0.0.13" --worker-count 3
refused 'is outside 10.0.0.0/24' --worker-ips "10.0.0.12" --server-url https://10.9.0.1:6443
refused 'must use the control plane' --worker-ips "10.0.0.12" --server-url https://51.0.0.10:6443
refused 'must belong to a registered control plane' --worker-ips "10.0.0.12" --server-url https://10.0.0.7:6443
refused 'requires an RFC1918 node CIDR' --worker-ips "10.0.0.12" --node-network-cidr 100.64.0.0/10
refused 'Invalid SSH port' --worker-ips "10.0.0.12" --ssh-port 70000
refused '--worker-ips is required' --non-interactive

# A valid list goes on to the control plane's network and then the nodes.
run --worker-ips " 10.0.0.12 , 10.0.0.13" || true
grep -q '^configure-k3s-control-plane-network --private-ip 10.0.0.1 --private-interface eno2 --restart' "$STATE/calls" \
  || fail "A valid list did not reach the control-plane network step: $(cat "$STATE/out")"
! grep -q 'join-secret' "$STATE/calls" || fail 'The join token reached an argument'

printf '[PASS] Node list checked before enrollment changes anything\n'
