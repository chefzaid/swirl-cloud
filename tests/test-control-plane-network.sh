#!/usr/bin/env bash
# Guard scripts/configure-k3s-control-plane-network.sh with stub ip, tailscale
# and systemctl on a fake root: a private default route is advertised alone; a
# public default route keeps the public address as the external IP while the
# private one carries the cluster; a private-only server stays private-only and
# refuses a public address; Tailscale is a fallback only when connected; a
# virtual interface or an address not on the interface is refused; K3s restarts
# only when the drop-in changed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin" FAKE="$STATE/root"
mkdir -p "$BIN" "$STATE/tmp"
# ADDRS="ens4=10.0.0.5 eth0=203.0.113.5"; ROUTE="SRC DEV"
cat > "$BIN/ip" <<'STUB'
#!/usr/bin/env bash
args=" $* "
if [[ "$args" == *" route get "* ]]; then
  read -r src dev <<< "$ROUTE"; [[ -n "$src" ]] && echo "1.1.1.1 via 192.0.2.1 dev $dev src $src uid 0"; exit 0
fi
want=""; [[ "$args" =~ \ dev\ ([^ ]+) ]] && want="${BASH_REMATCH[1]}"
found=1; n=2
for pair in $ADDRS; do
  name="${pair%%=*}" address="${pair#*=}"
  [[ -z "$want" || "$want" == "$name" ]] || continue
  [[ "$args" == *" -o "* ]] && echo "$n: $name    inet $address/24 brd 10.255.255.255 scope global $name" || echo "    inet $address/24 scope global $name"
  found=0; n=$((n + 1))
done
[[ -z "$want" ]] && exit 0
exit $found
STUB
cat > "$BIN/sudo" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$LOG"
command="$1"; shift; args=(); skip=0
for arg in "$@"; do
  if ((skip)); then skip=0; continue; fi
  [[ "$command" == install && ( "$arg" == -o || "$arg" == -g ) ]] && { skip=1; continue; }
  if [[ "$arg" == /* && "$arg" != "$TMPDIR"/* ]]; then args+=("$FAKE$arg"); else args+=("$arg"); fi
done
case "$command" in systemctl) exit 0 ;; *) exec "$command" "${args[@]}" ;; esac
STUB
printf '#!/usr/bin/env bash\n[[ "$1" == cat ]] && exit 0\nexit 0\n' > "$BIN/systemctl"
printf '#!/usr/bin/env bash\n[[ "${TS_CONNECTED:-yes}" == yes ]]\n' > "$BIN/tailscale"
chmod +x "$BIN"/*
CONFIG="$FAKE/etc/rancher/k3s/config.yaml.d/20-swirl-cloud-private-node-network.yaml"
run() { env PATH="$BIN:$PATH" FAKE="$FAKE" LOG="$STATE/log" TMPDIR="$STATE/tmp" "$@" bash "$ROOT/scripts/configure-k3s-control-plane-network.sh" \
    "${options[@]}"; }
fresh() { rm -rf "$FAKE" "$STATE/log"; mkdir -p "$FAKE"; options=(); }
has() { grep -Fqx "$1" "$CONFIG" || fail "Missing '$1' in: $(cat "$CONFIG")"; }

fresh
run ROUTE="10.0.0.5 ens4" ADDRS="ens4=10.0.0.5" > /dev/null || fail 'A private default route fails'
has 'node-ip: "10.0.0.5"'; has 'advertise-address: "10.0.0.5"'; has 'flannel-iface: "ens4"'
! grep -q node-external-ip "$CONFIG" || fail 'A private-only route advertises an external IP'

fresh
run ROUTE="203.0.113.5 eth0" ADDRS="eth0=203.0.113.5 docker0=172.17.0.1 ens4=10.1.0.5" > /dev/null || fail 'A public route fails'
has 'node-ip: "10.1.0.5"'; has 'node-external-ip: "203.0.113.5"'; has 'flannel-iface: "ens4"'

fresh; options=(--private-only)
run ROUTE="203.0.113.5 eth0" ADDRS="eth0=203.0.113.5 ens4=10.1.0.5" > /dev/null || fail 'Private-only fails'
has '# exposure: private-only'
! grep -q node-external-ip "$CONFIG" || fail 'A private-only server advertises its public address'
options=()
run ROUTE="203.0.113.5 eth0" ADDRS="eth0=203.0.113.5 ens4=10.1.0.5" > /dev/null || fail 'A rerun fails'
! grep -q node-external-ip "$CONFIG" || fail 'A rerun drops the private-only choice'
options=(--public-ip 198.51.100.7)
if run ROUTE="203.0.113.5 eth0" ADDRS="eth0=203.0.113.5 ens4=10.1.0.5" 2>/dev/null; then fail 'A private-only server takes a public IP'; fi

fresh
run ROUTE="203.0.113.5 eth0" ADDRS="eth0=203.0.113.5 tailscale0=100.64.0.3" > /dev/null || fail 'The Tailscale fallback fails'
has 'node-ip: "100.64.0.3"'; has 'flannel-iface: "tailscale0"'
fresh
if run ROUTE="203.0.113.5 eth0" ADDRS="eth0=203.0.113.5 tailscale0=100.64.0.3" TS_CONNECTED=no 2>/dev/null; then
    fail 'A disconnected Tailscale is used'; fi
[[ ! -e "$CONFIG" ]] || fail 'A drop-in was written for a disconnected Tailscale'

fresh; options=(--private-ip 172.17.0.1 --private-interface docker0)
if run ROUTE="203.0.113.5 eth0" ADDRS="docker0=172.17.0.1" 2>/dev/null; then fail 'A Docker bridge is accepted'; fi
fresh; options=(--private-ip 10.9.9.9 --private-interface ens4)
if run ROUTE="203.0.113.5 eth0" ADDRS="ens4=10.1.0.5" 2>/dev/null; then fail 'An address not on the interface is accepted'; fi
fresh; options=(--public-ip 10.2.0.1)
if run ROUTE="10.0.0.5 ens4" ADDRS="ens4=10.0.0.5" 2>/dev/null; then fail 'A private address is accepted as public'; fi

fresh; options=(--restart)
run ROUTE="10.0.0.5 ens4" ADDRS="ens4=10.0.0.5" > /dev/null
grep -q '^systemctl restart k3s' "$STATE/log" || fail 'A changed drop-in does not restart K3s'
rm -f "$STATE/log"
output="$(run ROUTE="10.0.0.5 ens4" ADDRS="ens4=10.0.0.5")"
! grep -q '^systemctl restart k3s' "$STATE/log" || fail 'An unchanged drop-in restarts K3s'
grep -q 'already current' <<< "$output" || fail 'An unchanged drop-in is not reported'

printf '[PASS] Control-plane node network\n'
