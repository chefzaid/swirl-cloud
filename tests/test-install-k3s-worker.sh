#!/usr/bin/env bash
# scripts/install-k3s-worker.sh end to end on a fake LAN host: stub ip,
# systemctl, dpkg, apt-get and curl, stub host configurators next to a copy of
# the installer, and a fake K3s installer served from a release tag and checked
# against its checksum (a tampered one never runs). A worker and a control plane join
# with the expected K3s arguments; the join token reaches K3s only in its
# environment, never in an argument; the firewall is enforced before K3s and
# again after; only missing packages are installed; the downloaded installer is
# removed. Every refusal (a role collision, a reserved label or taint, a public
# or out-of-network address, a bad name, port or exposure, no token) happens
# before anything on the host changes.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
if (( EUID != 0 )); then printf '[SKIP] Worker installer: runs as root, as on a node\n'; exit 0; fi
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin" COPY="$STATE/repo/scripts"
mkdir -p "$BIN" "$COPY/lib" "$STATE/repo/config"
cp "$ROOT/scripts/install-k3s-worker.sh" "$COPY/"
cp "$ROOT"/scripts/lib/*.sh "$COPY/lib/"
cp "$ROOT/config/platform.env" "$STATE/repo/config/"
TOKEN='K10secret-join-token::server:abc'
# A tested system (config/platform.env SUPPORTED_SYSTEMS), whatever runs the test.
printf 'ID=ubuntu\nVERSION_ID="26.04"\n' > "$STATE/os-release"
printf 'ID=debian\nVERSION_ID="13"\n' > "$STATE/os-release-debian"

# Host configurators: record the call, with the environment they rely on.
for helper in configure-k3s-apparmor configure-longhorn-host configure-k3s-registry-mirror configure-k3s-control-plane-network \
              configure-node-security configure-tailscale configure-ovh-vrack configure-k3s-kubelet-memory configure-k3s-audit \
              configure-k3s-api-endpoint configure-ha-control-planes; do
  printf '#!/usr/bin/env bash\necho "%s $* cidr=${K3S_NODE_NETWORK_CIDR:-} address=${K3S_PRIVATE_ADDRESS:-} registry=${K3S_REGISTRY_HOST:-}" >> "$CALLS"\n' \
    "$helper" > "$COPY/$helper.sh"
done
cat > "$BIN/systemctl" <<'STUB'
#!/usr/bin/env bash
echo "systemctl $*" >> "$CALLS"
case "$*" in
  "cat k3s.service") [[ -n "${HAS_SERVER:-}" ]] ;;
  "cat k3s-agent.service") [[ -n "${HAS_AGENT:-}" ]] ;;
esac
STUB
cat > "$BIN/ip" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  "-4 route get "*) echo "$4 dev eno2 src 10.0.0.12 uid 0" ;;
  "-4 -o address show scope global") echo "2: eno1    inet 51.0.0.10/24 scope global eno1"; echo "3: eno2    inet 10.0.0.12/24 scope global eno2"; echo "4: eno3    inet 10.0.0.13/24 scope global eno3" ;;
  "-4 route show default") echo "default via 51.0.0.1 dev eno1 proto static" ;;
  *) echo "unexpected ip $*" >&2; exit 2 ;;
esac
STUB
printf '#!/usr/bin/env bash\n[[ "$2" != jq && "$2" != nfs-common ]]\n' > "$BIN/dpkg"
printf '#!/usr/bin/env bash\necho "apt-get $*" >> "$CALLS"\n' > "$BIN/apt-get"
printf '#!/usr/bin/env bash\necho host1\n' > "$BIN/hostname"
# The fake K3s installer is served from a release tag's address; its checksum
# stands in for the pinned one (K3S_INSTALL_SCRIPT_SHA256).
cat > "$STATE/fake-k3s-install.sh" <<'INSTALLER'
echo "k3s-install $* url=$K3S_URL name=$K3S_NODE_NAME version=${INSTALL_K3S_VERSION:-} umask=$(umask)" >> "$CALLS"
printf '%s' "$K3S_TOKEN" > "$STATE/token-seen"
INSTALLER
FAKE_SHA256="$(sha256sum "$STATE/fake-k3s-install.sh" | cut -d' ' -f1)"
PINNED_VERSION="$(sed -n 's/^DEFAULT_K3S_INSTALL_VERSION=//p' "$ROOT/config/platform.env")"
cat > "$BIN/curl" <<'STUB'
#!/usr/bin/env bash
echo "curl $*" >> "$CALLS"
case "$*" in
  *"/cacerts"*) exit 0 ;;
  *"https://raw.githubusercontent.com/k3s-io/k3s/v"*"%2Bk3s"*"/install.sh"*)
    while [[ "$1" != --output ]]; do shift; done
    cp "$STATE/fake-k3s-install.sh" "$2" ;;
  *) exit 7 ;;
esac
STUB
chmod +x "$BIN"/* "$COPY"/*.sh

installers() { find /tmp -maxdepth 1 -name 'swirl-cloud-worker-installers.*' | sort; }
before="$(installers)"
run() {
  rm -f "$STATE/calls" "$STATE/token-seen"; touch "$STATE/calls"
  printf '%s\n' "$token" | env PATH="$BIN:$PATH" CALLS="$STATE/calls" STATE="$STATE" K3S_INSTALL_SCRIPT_SHA256="$FAKE_SHA256" \
    SWIRL_CLOUD_OS_RELEASE="$STATE/os-release" "${environment[@]}" \
    bash "$COPY/install-k3s-worker.sh" --non-interactive --token-stdin --transport lan --server-url 10.0.0.1 \
    --node-network-cidr 10.0.0.0/24 --domain Example.com "$@" > "$STATE/out" 2>&1
}
nothing_changed() {
  ! grep -Eq '^(apt-get|configure-|curl|k3s-install|systemctl enable)' "$STATE/calls" || fail "$1 changed the host: $(cat "$STATE/calls")"
}
line() { grep -m 1 -n "^$1" "$STATE/calls" | cut -d: -f1; }

token="$TOKEN" environment=()
run --node-name w1 --labels " tier=db , zone=a" --taints "dedicated=db:NoSchedule" || fail "The worker join fails: $(cat "$STATE/out")"
grep -qx "k3s-install agent --node-ip 10.0.0.12 --flannel-iface eno2 --node-label tier=db --node-label zone=a --node-label node.swirl-cloud.io/role=worker --node-label node.swirl-cloud.io/exposure=local --node-taint dedicated=db:NoSchedule url=https://10.0.0.1:6443 name=w1 version=$PINNED_VERSION umask=0022" "$STATE/calls" \
  || fail "Unexpected K3s arguments: $(grep k3s-install "$STATE/calls")"
[[ "$(cat "$STATE/token-seen")" == "$TOKEN" ]] || fail 'K3s did not receive the join token'
! grep -q "$TOKEN" "$STATE/calls" || fail 'The join token reached an argument'
grep -qx 'apt-get install -y -qq nfs-common' "$STATE/calls" || fail "Not only the missing packages were installed: $(grep apt-get "$STATE/calls")"
security="configure-node-security --apply --server-exposure local --node-role worker --control-plane-ip 10.0.0.1 --ssh-port 22 cidr=10.0.0.0/24 address=10.0.0.12 registry=registry.example.com"
[[ "$(grep -cx "$security" "$STATE/calls")" == 2 ]] || fail "The firewall was not enforced before and after K3s: $(grep configure-node-security "$STATE/calls")"
(( $(line configure-node-security) < $(line "curl -kfsS") && $(line "curl -kfsS") < $(line k3s-install) )) || fail 'K3s was installed before the firewall'
(( $(grep -n "^$security" "$STATE/calls" | tail -n 1 | cut -d: -f1) > $(line k3s-install) )) || fail 'The firewall was not reapplied after K3s'
grep -q '^configure-k3s-registry-mirror  .*registry=registry.example.com' "$STATE/calls" || fail 'The registry mirror is not the domain registry'
! grep -q '^configure-k3s-audit\|^configure-k3s-control-plane-network' "$STATE/calls" || fail 'A worker got control-plane configuration'
[[ "$(installers)" == "$before" ]] || fail 'The downloaded K3s installer was left behind'

# A control plane: the exact version, the server's own settings and a taint
# when it does not run workloads.
token="$TOKEN" environment=(K3S_ENROLLMENT_ROLE=control-plane)
run --node-name cp-2 --k3s-version v1.36.6+k3s1 --control-plane-schedulable false --api-endpoint-sans 10.0.0.5,api.example.internal \
  || fail "The control-plane join fails: $(cat "$STATE/out")"
grep -qx "k3s-install server --server https://10.0.0.1:6443 --node-ip 10.0.0.12 --advertise-address 10.0.0.12 --flannel-iface eno2 --disable traefik --secrets-encryption --write-kubeconfig-mode 600 --node-label svccontroller.k3s.cattle.io/enablelb=false --node-taint node-role.kubernetes.io/control-plane=true:NoSchedule --node-label node.swirl-cloud.io/role=control-plane --node-label node.swirl-cloud.io/exposure=local url=https://10.0.0.1:6443 name=cp-2 version=v1.36.6+k3s1 umask=0022" "$STATE/calls" \
  || fail "Unexpected server arguments: $(grep k3s-install "$STATE/calls")"
grep -qx 'apt-get install -y -qq nfs-common jq' "$STATE/calls" || fail 'A control plane did not get jq'
grep -q '^configure-k3s-control-plane-network --private-ip 10.0.0.12 --private-interface eno2 --private-only' "$STATE/calls" || fail 'The server network was not made private'
grep -q '^configure-k3s-api-endpoint --write-sans 10.0.0.5,api.example.internal' "$STATE/calls" || fail 'The API endpoint names were not written'
grep -q '^configure-node-security .* --private-control-plane ' "$STATE/calls" || fail 'The server firewall is not private'
(( $(line configure-k3s-audit) < $(line k3s-install) )) || fail 'The API audit policy came after the server started'

# Refusals, each before any change to the host.
check_refusal() {
  local message="$1"; shift
  if run "$@"; then fail "Accepted: $*"; fi
  grep -q -- "$message" "$STATE/out" || fail "Expected '$message' for $*: $(cat "$STATE/out")"
  nothing_changed "$*"
}
token="$TOKEN" environment=()
check_refusal 'Reserved topology label' --node-name w1 --labels "node.swirl-cloud.io/role=control-plane"
check_refusal 'must be an exact release' --node-name w1 --k3s-version stable
# An untested system joins only when told to.
token="$TOKEN" environment=(SWIRL_CLOUD_OS_RELEASE="$STATE/os-release-debian")
check_refusal 'not one installations are tested on' --node-name w1
run --node-name w1 --allow-untested-system || fail "An untested system is refused although allowed: $(cat "$STATE/out")"
grep -q '^k3s-install agent' "$STATE/calls" || fail 'An allowed untested system did not join'
token="$TOKEN" environment=()
# A script that does not match its checksum never runs.
token="$TOKEN" environment=(K3S_INSTALL_SCRIPT_SHA256="$(printf '0%.0s' {1..64})")
if run --node-name w1; then fail 'A tampered K3s install script was accepted'; fi
grep -q 'does not match its pinned checksum' "$STATE/out" || fail "Expected a checksum refusal: $(cat "$STATE/out")"
! grep -q '^k3s-install' "$STATE/calls" || fail 'A tampered K3s install script ran'
token="$TOKEN" environment=()
check_refusal 'Reserved topology label' --node-name w1 --labels "a=b,node-role.kubernetes.io/master=true"
check_refusal 'Labels cannot contain an empty item' --node-name w1 --labels "a=b,,c=d"
check_refusal 'Taints cannot contain an empty item' --node-name w1 --taints "a=b:NoSchedule, "
check_refusal 'must use the control plane' --node-name w1 --server-url 51.15.0.1
check_refusal 'is not configured on this host' --node-name w1 --node-ip 10.0.0.99
check_refusal 'is not the local route source' --node-name w1 --node-ip 10.0.0.13
check_refusal 'Worker node IP must be RFC1918' --node-name w1 --node-ip 51.0.0.10
check_refusal 'K3s server address 10.0.0.1 is outside 10.1.0.0/24' --node-name w1 --node-network-cidr 10.1.0.0/24
check_refusal 'SSH port must be' --node-name w1 --ssh-port 0
check_refusal 'Internet-facing workers are forbidden' --node-name w1 --worker-exposure public
check_refusal 'Invalid node name' --node-name W_1
check_refusal 'must be an exact release' --node-name w1 --k3s-version "v1 x"
check_refusal 'Unknown option' --node-name w1 --bogus
environment=(HAS_SERVER=1)
check_refusal 'already has a K3s server service' --node-name w1
environment=(K3S_ENROLLMENT_ROLE=control-plane HAS_AGENT=1)
check_refusal 'refusing to change its role' --node-name cp-2 --k3s-version v1.36.6+k3s1 --control-plane-schedulable true
environment=(K3S_ENROLLMENT_ROLE=control-plane)
check_refusal 'exact --k3s-version' --node-name cp-2 --control-plane-schedulable true
check_refusal 'control-plane-schedulable true|false' --node-name cp-2 --k3s-version v1.36.6+k3s1
check_refusal 'through --control-plane-schedulable' --node-name cp-2 --k3s-version v1.36.6+k3s1 --control-plane-schedulable true \
  --taints "node-role.kubernetes.io/control-plane:NoSchedule"
token="" environment=()
printf '' > "$STATE/empty"
rm -f "$STATE/calls"; touch "$STATE/calls"
if env PATH="$BIN:$PATH" CALLS="$STATE/calls" STATE="$STATE" SWIRL_CLOUD_OS_RELEASE="$STATE/os-release" \
  bash "$COPY/install-k3s-worker.sh" --non-interactive --token-stdin \
  --transport lan --server-url 10.0.0.1 --node-network-cidr 10.0.0.0/24 --domain example.com --node-name w1 < "$STATE/empty" > "$STATE/out" 2>&1; then
  fail 'A join without a token is accepted'
fi
grep -q 'Could not read the join token' "$STATE/out" || fail "No message without a token: $(cat "$STATE/out")"
nothing_changed 'No token'
[[ "$(installers)" == "$before" ]] || fail 'A refused run left an installer directory'

printf '[PASS] Worker and control-plane installer\n'
