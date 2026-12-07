#!/usr/bin/env bash
# scripts/lib/k3s-installer.sh: K3s installs only run the install script of an
# exact release, fetched from its tag and matching the checksum pinned in
# config/platform.env (or K3S_INSTALL_SCRIPT_SHA256 for another version); a
# channel name, an unpinned version or a changed script is refused, and no script
# downloads get.k3s.io any more.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
# shellcheck source=../config/platform.env
source "$ROOT/config/platform.env"
# shellcheck source=../scripts/lib/k3s-installer.sh
source "$ROOT/scripts/lib/k3s-installer.sh"

[[ "$DEFAULT_K3S_INSTALL_SCRIPT_SHA256" =~ ^[0-9a-f]{64}$ ]] || fail 'config/platform.env pins no install script checksum'
[[ "$(k3s_installer_url v1.36.6+k3s1)" == 'https://raw.githubusercontent.com/k3s-io/k3s/v1.36.6%2Bk3s1/install.sh' ]] || \
    fail "Unexpected script address: $(k3s_installer_url v1.36.6+k3s1)"

k3s_installer_ready "$DEFAULT_K3S_INSTALL_VERSION" 2>/dev/null || fail 'The pinned version is refused'
for version in stable latest '' v1.36 'v1.36.6+k3s1;id' v1.36.6; do
    if k3s_installer_ready "$version" 2>/dev/null; then fail "Version '$version' is accepted"; fi
done
if k3s_installer_ready v1.99.0+k3s1 2> "$STATE/err"; then fail 'An unpinned version is accepted'; fi
grep -q 'set K3S_INSTALL_SCRIPT_SHA256' "$STATE/err" || fail "An unpinned version is refused without saying how: $(cat "$STATE/err")"
K3S_INSTALL_SCRIPT_SHA256="$(printf 'a%.0s' {1..64})" k3s_installer_ready v1.99.0+k3s1 || fail 'A version with its own checksum is refused'
if K3S_INSTALL_SCRIPT_SHA256=abc k3s_installer_ready v1.99.0+k3s1 2>/dev/null; then fail 'A malformed checksum is accepted'; fi

# The download is kept only when it matches; curl is a stub serving SERVED.
curl() {
    while [[ "$1" != --output ]]; do shift; done
    printf '%s' "$SERVED" > "$2"
}
SERVED='echo k3s'
expected="$(printf '%s' "$SERVED" | sha256sum | cut -d' ' -f1)"
K3S_INSTALL_SCRIPT_SHA256="$expected" fetch_k3s_installer v1.36.6+k3s1 "$STATE/install.sh" || fail 'A matching script is refused'
[[ -x "$STATE/install.sh" ]] || fail 'The fetched script is not executable'
SERVED='echo tampered'
if K3S_INSTALL_SCRIPT_SHA256="$expected" fetch_k3s_installer v1.36.6+k3s1 "$STATE/tampered.sh" 2>/dev/null; then
    fail 'A changed script is accepted'
fi
[[ ! -e "$STATE/tampered.sh" ]] || fail 'A changed script is left on disk'

if grep -rn 'https://get\.k3s\.io' "$ROOT/install-control-plane.sh" "$ROOT/scripts" "$ROOT/ansible"; then
    fail 'A script still runs the unpinned get.k3s.io installer'
fi
for script in install-control-plane.sh scripts/install-k3s-worker.sh scripts/install-application-cluster.sh; do
    grep -q 'k3s_installer_ready' "$ROOT/$script" || fail "$script does not check the K3s script before changing the host"
done
grep -q 'K3S_INSTALL_SCRIPT_SHA256=' "$ROOT/scripts/lib/node-enrollment.sh" || fail 'Remote nodes are not given the checksum'
grep -q 'K3S_INSTALLER_LIBRARY' "$ROOT/scripts/lib/node-enrollment.sh" || fail 'Remote nodes do not receive the K3s installer library'

printf '[PASS] K3s install scripts are pinned and checked\n'
