#!/usr/bin/env bash
# configure-node-security.sh --apply checks every input and the private-network
# preflight before its first host change (the search sysctl, then the host
# baseline, the firewall and SSH). A stub sudo records each privileged command,
# runs none, and stops the script at the first change, so nothing here touches
# this machine: a bad SSH_ALLOWED_USERS, CLOUDFLARE_PROXY_ONLY, BAN_EXEMPT_IPS
# or node CIDR, a node network with no local interface, a Tailscale node without
# Tailscale and a private node whose SSH session is not the proven private one
# are refused before it; a valid public control plane reaches it.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin"; mkdir -p "$BIN"
cat > "$BIN/sudo" <<'STUB'
#!/usr/bin/env bash
[[ "$1" != -n ]] || shift
echo "sudo $*" >> "$CALLS"
case "$1" in
  test|cat) exit 1 ;;               # no saved policy on this host
  sshd) exec sshd "${@:2}" ;;       # reads the settings, changes nothing
  tailscale) exec tailscale "${@:2}" ;;
  sysctl) [[ "$2" != -p ]] || { echo "FIRST CHANGE" >> "$CALLS"; exit 97; } ;;
esac
echo "FIRST CHANGE" >> "$CALLS"; exit 97
STUB
printf '#!/usr/bin/env bash\n[[ "$1" == -n ]] && echo 262144\n' > "$BIN/sysctl"
# sshd -T as on a host: it needs root (SSHD_NEEDS_ROOT=1 fails it, as without sudo rights).
printf '#!/usr/bin/env bash\n[[ -z "${SSHD_NEEDS_ROOT:-}" ]] || exit 1\necho "port 22"\n' > "$BIN/sshd"
cat > "$BIN/ip" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  "-4 route get 10.0.0.2") echo "10.0.0.2 dev eno2 src 10.0.0.12 uid 0" ;;
  "-4 route get 1.1.1.1") echo "1.1.1.1 via 51.0.0.1 dev eno1 src 51.0.0.10 uid 0" ;;
  "-4 route get "*) echo "$4 via 51.0.0.1 dev eno1 src 51.0.0.10 uid 0" ;;
  "-4 route show default") echo "default via 51.0.0.1 dev eno1" ;;
  "-4 -o address show scope global") echo "2: eno1    inet 51.0.0.10/24 scope global eno1"; echo "3: eno2    inet 10.0.0.12/24 scope global eno2" ;;
  *"show dev tailscale0"*) exit 1 ;;
  *) exit 0 ;;
esac
STUB
chmod +x "$BIN"/*

run() {
  : > "$STATE/calls"
  env -u SSH_CONNECTION PATH="$BIN:$PATH" CALLS="$STATE/calls" USER=admin SUDO_USER=admin "$@" > "$STATE/out" 2>&1
}
refused() {
  local message="$1"; shift
  if run "$@"; then fail "Accepted: $*"; fi
  grep -q -- "$message" "$STATE/out" || fail "Expected '$message' for $*: $(cat "$STATE/out")"
  ! grep -q 'FIRST CHANGE' "$STATE/calls" || fail "The host was changed before refusing: $*: $(cat "$STATE/calls")"
}
SCRIPT="$ROOT/scripts/configure-node-security.sh"

refused 'SSH_ALLOWED_USERS must be' SSH_ALLOWED_USERS="alice,bob" bash "$SCRIPT" --apply
# A run that cannot read the SSH port says so instead of ending without a word.
refused 'Cannot read the SSH port' SSHD_NEEDS_ROOT=1 bash "$SCRIPT" --apply
refused 'CLOUDFLARE_PROXY_ONLY must be true or false' CLOUDFLARE_PROXY_ONLY=1 bash "$SCRIPT" --apply
refused 'BAN_EXEMPT_IPS must list' BAN_EXEMPT_IPS="example.com" bash "$SCRIPT" --apply
refused 'K3S_NODE_NETWORK_CIDR must be RFC1918' K3S_NODE_NETWORK_CIDR=203.0.113.0/24 bash "$SCRIPT" --apply
refused 'Unable to find a private control-plane interface within 10.9.0.0/24' K3S_NODE_NETWORK_CIDR=10.9.0.0/24 bash "$SCRIPT" --apply
refused 'install Tailscale before selecting' K3S_NODE_NETWORK_CIDR=100.64.0.0/10 bash "$SCRIPT" --apply
# A private worker: only the proven private SSH session may close public ingress.
worker=(K3S_NODE_NETWORK_CIDR=10.0.0.0/24 CONTROL_PLANE_IP=10.0.0.2 bash "$SCRIPT" --apply --node-role worker --server-exposure local)
refused 'without a proven private SSH session' "${worker[@]}"
refused 'current SSH port 22 differs from configured port 2222' SSH_CONNECTION="10.0.0.2 50000 10.0.0.12 22" "${worker[@]}" --ssh-port 2222
refused 'current SSH client 10.0.0.9 is not control plane' SSH_CONNECTION="10.0.0.9 50000 10.0.0.12 22" "${worker[@]}"

# Valid settings reach the first change (where the stub stops the run).
run SSH_ALLOWED_USERS="alice bob" K3S_NODE_NETWORK_CIDR=10.0.0.0/24 bash "$SCRIPT" --apply || true
grep -q 'FIRST CHANGE' "$STATE/calls" || fail "A valid control plane did not reach its first change: $(cat "$STATE/out")"
run SSH_CONNECTION="10.0.0.2 50000 10.0.0.12 22" "${worker[@]}" || true
grep -q 'FIRST CHANGE' "$STATE/calls" || fail "A valid private worker did not reach its first change: $(cat "$STATE/out")"

printf '[PASS] Node security checks its inputs before changing the host\n'
