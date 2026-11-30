#!/usr/bin/env bash
# configure-tailscale.sh refuses a --tag-ip outside Tailscale's range and a
# hostname that is not one DNS label before it installs anything, rewrites the
# tailnet policy or touches this host: curl, apt-get, sudo, systemctl and
# tailscale are stubs that record every call.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin"; mkdir -p "$BIN"
for tool in curl apt-get sudo systemctl tailscale; do
  printf '#!/usr/bin/env bash\necho "%s $*" >> "$CALLS"\nexit 0\n' "$tool" > "$BIN/$tool"
done
printf '#!/usr/bin/env bash\nexit 1\n' > "$BIN/dpkg"
chmod +x "$BIN"/*

refused() {
  local message="$1"; shift
  : > "$STATE/calls"
  if env PATH="$BIN:$PATH" CALLS="$STATE/calls" TAILSCALE_API_TOKEN=tskey-api-test123 \
      bash "$ROOT/scripts/configure-tailscale.sh" --role worker --non-interactive "$@" > "$STATE/out" 2>&1 < /dev/null; then
    fail "Accepted: $*"
  fi
  grep -q -- "$message" "$STATE/out" || fail "Expected '$message' for $*: $(cat "$STATE/out")"
  [[ ! -s "$STATE/calls" ]] || fail "Changed something before refusing $*: $(cat "$STATE/calls")"
}
refused '--tag-ip must be a Tailscale IPv4 address' --tag-ip 10.0.0.12
refused '--tag-ip must be a Tailscale IPv4 address' --tag-ip ""
refused '--tag-ip must be a Tailscale IPv4 address' --tag-ip 100.128.0.1
refused 'one DNS label' --hostname "web_01"
refused 'one DNS label' --hostname "-web"
refused 'one DNS label' --hostname "$(printf 'a%.0s' {1..64})"

printf '[PASS] Tailscale node inputs checked before any change\n'
