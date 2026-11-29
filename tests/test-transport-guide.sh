#!/usr/bin/env bash
# Guard scripts/lib/transport-guide.sh without a terminal, with a stand-in
# configurator: a Tailscale token must look like a personal API token and
# reaches the configurator on standard input, never in its arguments; a token
# the provider refuses fails the run instead of looping; vRack automation is
# chosen from the credentials present, passes them in the environment only, and
# needs all four; the API region picks the token page; LAN needs no answers.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
info() { printf 'INFO %s\n' "$*" >> "$STATE/messages"; }
warn() { printf 'WARN %s\n' "$*" >> "$STATE/messages"; }
error() { printf 'ERROR %s\n' "$*" >&2; exit 1; }
# shellcheck source=scripts/lib/transport-guide.sh
source "$ROOT/scripts/lib/transport-guide.sh"
cat > "$STATE/configurator" <<'STUB'
#!/usr/bin/env bash
{ printf 'ARGS %s\n' "$*"; printf 'ENV %s %s %s\n' "${OVH_APPLICATION_KEY:-}" "${OVH_APPLICATION_SECRET:-}" "${OVH_CONSUMER_KEY:-}"
  [[ " $* " == *" --api-token-stdin "* ]] && printf 'STDIN %s\n' "$(cat)"; } >> "$CALLS"
exit "${VERIFY_EXIT:-0}"
STUB
chmod +x "$STATE/configurator"
export CALLS="$STATE/calls"

TAILSCALE_TAILNET=- TAILSCALE_MESH_NAME=swirl TAILSCALE_NODE_HOSTNAME=node-1 TAILSCALE_AUTH_KEY_EXPIRY_SECONDS=600
TAILSCALE_API_TOKEN=tskey-api-abc123_XYZ
transport_guide_tailscale_account true "$STATE/configurator" || fail 'A valid Tailscale token is refused'
grep -Fqx 'STDIN tskey-api-abc123_XYZ' "$CALLS" || fail 'The token does not reach the configurator on stdin'
! grep '^ARGS' "$CALLS" | grep -q 'tskey-api' || fail 'The token appears in the configurator arguments'
grep -q -- '--tailnet - --mesh-name swirl' "$CALLS" || fail 'The tailnet and mesh are not passed'
for bad in tskey-auth-abc "tskey-api-" "tskey-api-a b" ""; do
    TAILSCALE_API_TOKEN="$bad"
    if transport_guide_tailscale_account true "$STATE/configurator"; then fail "Token '$bad' is accepted"; fi
done
TAILSCALE_API_TOKEN=tskey-api-abc
if VERIFY_EXIT=1 transport_guide_tailscale_account true "$STATE/configurator"; then fail 'A refused token passes'; fi

[[ "$(transport_guide_vrack_token_url ovh-eu)" == https://eu.api.ovh.com/createToken/ ]] || fail 'Wrong EU token page'
[[ "$(transport_guide_vrack_token_url ovh-us)" == https://api.us.ovhcloud.com/createToken/ ]] || fail 'Wrong US token page'
if transport_guide_vrack_token_url ovh-mars >/dev/null; then fail 'An unknown region has a token page'; fi

rm -f "$CALLS" "$STATE/messages"
OVH_VRACK_AUTOMATE_ACCOUNT="" OVH_APPLICATION_KEY="" OVH_APPLICATION_SECRET="" OVH_CONSUMER_KEY="" OVH_VRACK_SERVICE_NAME="" OVH_API_ENDPOINT=ovh-eu
transport_guide_vrack_account true "$STATE/configurator" || fail 'Manual vRack attachment fails'
[[ "$OVH_VRACK_AUTOMATE_ACCOUNT" == false ]] || fail 'Automation is chosen without credentials'
[[ ! -e "$CALLS" ]] || fail 'The OVHcloud API is called without credentials'
grep -q '^WARN Using manually confirmed' "$STATE/messages" || fail 'Manual attachment is not reported'

OVH_VRACK_AUTOMATE_ACCOUNT="" OVH_APPLICATION_KEY=ak OVH_APPLICATION_SECRET=as OVH_CONSUMER_KEY=ck OVH_VRACK_SERVICE_NAME=pn-123
transport_guide_vrack_account true "$STATE/configurator" || fail 'Automated vRack verification fails'
[[ "$OVH_VRACK_AUTOMATE_ACCOUNT" == true ]] || fail 'Automation is not chosen with credentials'
grep -Fqx 'ENV ak as ck' "$CALLS" || fail 'The credentials are not passed in the environment'
! grep '^ARGS' "$CALLS" | grep -Eq ' (as|ck)( |$)' || fail 'A secret appears in the configurator arguments'
grep -q -- '--vrack pn-123 --ovh-endpoint ovh-eu' "$CALLS" || fail 'The vRack is not named'

OVH_VRACK_AUTOMATE_ACCOUNT=true OVH_CONSUMER_KEY=""
if transport_guide_vrack_account true "$STATE/configurator"; then fail 'Automation runs without every credential'; fi
OVH_CONSUMER_KEY=ck
if VERIFY_EXIT=1 transport_guide_vrack_account true "$STATE/configurator"; then fail 'Refused credentials pass'; fi
OVH_VRACK_AUTOMATE_ACCOUNT=maybe
if transport_guide_vrack_account true "$STATE/configurator"; then fail 'An invalid automation flag passes'; fi

transport_guide_lan true < /dev/null || fail 'A non-interactive LAN setup fails'

printf '[PASS] Transport guides\n'
