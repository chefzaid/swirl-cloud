#!/usr/bin/env bash
# Guard scripts/lib/cloudflare-edge.sh with a stubbed Cloudflare API: Registry
# bot compatibility does nothing when disabled or when the Registry is not
# published, turns basic Bot Fight Mode off (it has no per-host exception),
# adds a Super Bot Fight Mode skip rule for the Registry host only, fails when
# the token cannot read Bot Management or the mode stays on; the edge rules
# always strip client X-Forwarded-For on the platform's hosts and add the WAF,
# rate-limit and cache rules only when enabled.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT

harness() {
    # $1: bot_management answers, one JSON per line (each GET takes the next)
    cat > "$STATE/case.sh" <<HARNESS
set -euo pipefail
WORK_DIR="$STATE/work"; mkdir -p "\$WORK_DIR"
ZONE_ID=zone ZONE_NAME=example.com
DNS_HOSTS=(\${HOSTS:-grafana.example.com registry.example.com})
ENABLE_REGISTRY_API_COMPATIBILITY=\${COMPAT:-true} ENABLE_WAF=\${WAF:-false} ENABLE_RATE_LIMIT=\${RATE:-false} ENABLE_CACHE_RULES=\${CACHE:-false}
answers=()
while IFS= read -r line; do answers+=("\$line"); done < "$STATE/answers"
# cf_request runs in command substitutions (subshells): count GETs in a file.
echo 0 > "$STATE/calls"
cf_request() {
    echo "\$1 \$2 \${3:-}" >> "$STATE/requests"
    if [[ "\$1" == GET ]]; then
        local calls; calls="\$(cat "$STATE/calls")"
        printf '%s' "\${answers[\$calls]}"; echo "\$((calls + 1))" > "$STATE/calls"
    else
        echo '{"success":true}'
    fi
}
require_success() { jq -e '.success == true' <<< "\$1" >/dev/null || { echo "ERROR \$2" >&2; exit 1; }; }
reconcile_ruleset_rule() { cp "\$4" "$STATE/rule-\$1-\$(basename "\$4")"; echo "\$1|\$3" >> "$STATE/rules"; }
step() { :; }; info() { :; }; warn() { :; }
error() { echo "ERROR \$*" >&2; exit 1; }
source "$ROOT/scripts/lib/cloudflare-edge.sh"
\$FUNCTION
echo "STATUS \${REGISTRY_BOT_STATUS:-}"
HARNESS
}
run() { rm -rf "$STATE/requests" "$STATE/rules" "$STATE"/rule-* "$STATE/work"; harness; env "$@" bash "$STATE/case.sh"; }
answers() { printf '%s\n' "$@" > "$STATE/answers"; }

answers '{"success":true,"result":{"fight_mode":false}}'
[[ "$(run FUNCTION=configure_registry_bot_compatibility COMPAT=false)" == "STATUS left unchanged" ]] || fail 'Disabled compatibility changed something'
[[ ! -e "$STATE/requests" ]] || fail 'Disabled compatibility called Cloudflare'
[[ "$(run FUNCTION=configure_registry_bot_compatibility HOSTS=grafana.example.com)" == "STATUS not applicable" ]] || \
    fail 'An unpublished Registry is reconciled'

answers '{"success":true,"result":{"fight_mode":true}}' '{"success":true,"result":{"fight_mode":false}}'
out="$(run FUNCTION=configure_registry_bot_compatibility)"
[[ "$out" == "STATUS basic Bot Fight Mode disabled" ]] || fail "Unexpected status: $out"
grep -q '^PUT /zones/zone/bot_management' "$STATE/requests" || fail 'Basic Bot Fight Mode is not turned off'
jq -e '.fight_mode == false' "$STATE/work/registry-bot-management.json" >/dev/null || fail 'The PUT does not disable fight_mode'

answers '{"success":true,"result":{"fight_mode":false,"sbfm_definitely_automated":"block"}}' '{"success":true,"result":{"fight_mode":false}}'
out="$(run FUNCTION=configure_registry_bot_compatibility)"
[[ "$out" == "STATUS Super Bot Fight Mode skipped for registry.example.com" ]] || fail "Unexpected status: $out"
rule="$STATE/rule-http_request_firewall_custom-rule-registry-sbfm-skip.json"
jq -e '.action == "skip" and .action_parameters.phases == ["http_request_sbfm"] and .expression == "(http.host eq \"registry.example.com\")"' \
    "$rule" >/dev/null || fail 'The skip rule is not limited to the Registry host'
! grep -q '^PUT ' "$STATE/requests" || fail 'Super Bot Fight Mode alone changed the zone setting'

answers '{"success":true,"result":{"fight_mode":false}}' '{"success":true,"result":{"fight_mode":false}}'
[[ "$(run FUNCTION=configure_registry_bot_compatibility)" == "STATUS compatible" ]] || fail 'A compatible zone is not recognised'

answers '{"success":false,"errors":[{"code":10000}]}'
if run FUNCTION=configure_registry_bot_compatibility > "$STATE/out" 2>&1; then fail 'A token without Bot Management access passes'; fi
grep -q 'Bot Management -> Read and Edit' "$STATE/out" || fail 'The missing permission is not named'

answers '{"success":true,"result":{"fight_mode":true}}' '{"success":true,"result":{"fight_mode":true}}'
if run FUNCTION=configure_registry_bot_compatibility > "$STATE/out" 2>&1; then fail 'A fight mode that stays on passes'; fi
grep -q 'still challenges Registry API clients' "$STATE/out" || fail 'The failed verification is not reported'

run FUNCTION=configure_edge_rules > /dev/null
[[ "$(cat "$STATE/rules")" == "http_request_late_transform|swirl-cloud: discard client-supplied forwarding chains" ]] || \
    fail "Rules with everything off: $(cat "$STATE/rules")"
jq -e '.expression == "(http.host in {\"grafana.example.com\" \"registry.example.com\"})" and
       .action_parameters.headers["x-forwarded-for"].operation == "remove"' \
    "$STATE/rule-http_request_late_transform-rule-client-ip.json" >/dev/null || fail 'X-Forwarded-For is not stripped on every host'
run FUNCTION=configure_edge_rules WAF=true RATE=true CACHE=true > /dev/null
[[ "$(cut -d'|' -f1 "$STATE/rules" | sort | tr '\n' ' ')" == "http_ratelimit http_request_cache_settings http_request_firewall_custom http_request_late_transform " ]] || \
    fail "Rules with everything on: $(cat "$STATE/rules")"
jq -e '.action == "block" and (.expression | contains("/.env") and contains("TRACE"))' \
    "$STATE/rule-http_request_firewall_custom-rule-waf.json" >/dev/null || fail 'The WAF rule lost its targets'
jq -e '.ratelimit.requests_per_period == 20 and .ratelimit.period == 10' "$STATE/rule-http_ratelimit-rule-rate-limit.json" >/dev/null || \
    fail 'The login rate limit changed'
jq -e '.action_parameters.cache == false and (.expression | contains("authorization"))' \
    "$STATE/rule-http_request_cache_settings-rule-cache.json" >/dev/null || fail 'Authenticated traffic may be cached'

printf '[PASS] Cloudflare edge rules\n'
