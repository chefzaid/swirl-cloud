#!/usr/bin/env bash
# Guard scripts/lib/installer-prompts.sh: values fall back to their default,
# secrets are not echoed and a mismatched confirmation leaves nothing behind,
# yes/no follows its default (and only its default when non-interactive), and
# the node transport accepts its aliases, re-asks after a wrong answer, and
# refuses an unknown or missing value without a terminal.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
# shellcheck source=scripts/lib/installer-prompts.sh
source "$ROOT/scripts/lib/installer-prompts.sh"
domain="" secret="" pw="" transport=""

installer_prompt_value domain "Domain" example.com <<< "" 2>/dev/null
[[ "$domain" == example.com ]] || fail "An empty answer does not take the default: $domain"
installer_prompt_value domain "Domain" example.com <<< "acme.fr" 2>/dev/null
[[ "$domain" == acme.fr ]] || fail 'An answer is not kept'

output="$(installer_prompt_secret secret "Password" 2>&1 <<< 's3cret value'; printf '|%s' "$secret")"
[[ "$output" == *"|s3cret value" ]] || fail "The secret is not read whole: $output"
[[ "${output%|*}" != *"s3cret"* ]] || fail 'The secret is echoed'

installer_prompt_confirmed_secret pw "Password" "Again" 2>/dev/null < <(printf 'one\none\n') || fail 'A matching confirmation fails'
[[ "$pw" == one ]] || fail 'A confirmed secret is not kept'
pw=leftover
if installer_prompt_confirmed_secret pw "Password" "Again" 2>/dev/null < <(printf 'one\ntwo\n'); then fail 'A mismatch passes'; fi
[[ -z "$pw" ]] || fail 'A mismatched secret is left behind'

installer_prompt_yes_no "Continue?" Y <<< "" >/dev/null 2>&1 || fail 'Y default refuses an empty answer'
if installer_prompt_yes_no "Continue?" N <<< "" >/dev/null 2>&1; then fail 'N default accepts an empty answer'; fi
installer_prompt_yes_no "Continue?" N <<< "y" >/dev/null 2>&1 || fail 'y is refused'
if installer_prompt_yes_no "Continue?" Y <<< "yes please" >/dev/null 2>&1; then fail 'A sentence counts as yes'; fi
installer_prompt_yes_no "Continue?" Y true || fail 'Non-interactive Y refuses'
if installer_prompt_yes_no "Continue?" N true; then fail 'Non-interactive N accepts'; fi
status=0; installer_prompt_yes_no "Continue?" maybe 2>/dev/null || status=$?
[[ $status == 2 ]] || fail 'An invalid default is accepted'

for alias in OVH v-rack vRack; do
    installer_select_node_transport transport "$alias"; [[ "$transport" == vrack ]] || fail "$alias is not vRack"
done
installer_select_node_transport transport tailnet; [[ "$transport" == tailscale ]] || fail 'tailnet is not Tailscale'
installer_select_node_transport transport private-network; [[ "$transport" == lan ]] || fail 'private-network is not LAN'
status=0; installer_select_node_transport transport wireguard || status=$?
[[ $status == 2 ]] || fail 'An unknown transport is accepted'
status=0; installer_select_node_transport transport "" vrack true || status=$?
[[ $status == 1 ]] || fail 'A missing transport passes without a terminal'
installer_select_node_transport transport "" tailscale false < <(printf 'banana\n3\n') 2>/dev/null
[[ "$transport" == lan ]] || fail "A wrong answer is not asked again: $transport"
installer_select_node_transport transport "" tailscale false <<< "" 2>/dev/null
[[ "$transport" == tailscale ]] || fail 'The default transport is not taken'

printf '[PASS] Installer prompts\n'
