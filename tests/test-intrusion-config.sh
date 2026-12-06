#!/usr/bin/env bash
# Guard the CrowdSec and Fail2ban configuration without a host: the bouncer key
# reaches the local API on standard input only, a saved key is reused only when
# the API accepts it (the package's placeholder is not), a new bouncer is
# registered otherwise, the bouncer drops banned sources on input and forward
# for IPv4 and IPv6, Fail2ban watches the configured SSH port and never bans the
# addresses in FAIL2BAN_IGNORE_IPS, which a rerun keeps.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../scripts" && pwd)"
# shellcheck source=../scripts/lib/network.sh
source "$SCRIPT_DIR/lib/network.sh"
# shellcheck source=../scripts/lib/intrusion-config.sh
source "$SCRIPT_DIR/lib/intrusion-config.sh"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
err() { printf '%s\n' "$*" >&2; exit 1; }
info() { :; }
sleep() { :; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
LOG="$STATE/log"
backup_file_if_exists() { :; }
write_root_file() { cat > "$STATE/${1//\//_}"; }
written() { cat "$STATE/${1//\//_}"; }

# The local API answers with the queued codes in turn (000: not up yet); the
# header arrives on stdin. curl runs in a subshell, so the queue is a file.
QUEUE="$STATE/codes"
codes() { printf '%s\n' "$@" > "$QUEUE"; }
curl() {
    local header code
    header="$(cat)"
    printf 'curl %s | stdin=%s\n' "$*" "$header" >> "$LOG"
    code="$(head -n 1 "$QUEUE")"
    sed -i 1d "$QUEUE"
    printf '%s' "${code:-000}"
}
SAVED_KEY=""
sudo() {
    case "$1" in
        test) [[ -n "$SAVED_KEY" ]] ;;
        awk) printf '%s\n' "$SAVED_KEY" ;;
        cscli) printf 'cscli %s\n' "$*" >> "$LOG"; printf 'new-bouncer-key\n' ;;
        *) "$@" ;;
    esac
}
hostname() { printf 'node-1\n'; }

: > "$LOG"
codes 000 000 200
crowdsec_bouncer_key_valid key-1 || fail 'A key accepted after the API starts is refused'
[[ "$(grep -c '^curl' "$LOG")" == 3 ]] || fail 'The check does not wait for the API to start'
grep -Fq '| stdin=X-Api-Key: key-1' "$LOG" || fail 'The key is not sent on standard input'
! grep -v '| stdin=' "$LOG" | grep -Fq key-1 || fail 'The key is on the command line'
grep -Fq 'curl -s -o /dev/null -w %{http_code} -H @- http://127.0.0.1:8080/v1/decisions' "$LOG" || fail 'The key is not checked locally'
codes 403
if crowdsec_bouncer_key_valid key-1; then fail 'A rejected key is accepted'; fi
codes
if crowdsec_bouncer_key_valid key-1; then fail 'A key is accepted while the API never answers'; fi

# A saved key the API accepts is reused; a placeholder or a rejected key is replaced.
: > "$LOG"
SAVED_KEY=saved-key
codes 200
[[ "$(get_crowdsec_bouncer_api_key)" == saved-key ]] || fail 'A valid saved key is replaced'
! grep -q cscli "$LOG" || fail 'A bouncer is registered although the saved key works'
SAVED_KEY='<API_KEY>'
codes 401
: > "$LOG"
[[ "$(get_crowdsec_bouncer_api_key)" == new-bouncer-key ]] || fail 'The placeholder key is kept'
grep -Eq 'cscli bouncers add swirl-cloud-node-1-firewall-bouncer-[0-9]+ -o raw' "$LOG" || fail 'The new bouncer is not named for the host'
SAVED_KEY=""
[[ "$(get_crowdsec_bouncer_api_key)" == new-bouncer-key ]] || fail 'No bouncer is registered on a fresh host'
sudo() { case "$1" in test) return 1 ;; cscli) return 1 ;; *) "$@" ;; esac; }
if (get_crowdsec_bouncer_api_key) 2>/dev/null; then fail 'A missing key is accepted'; fi

# The bouncer configuration.
write_crowdsec_bouncer_config bouncer-key
config="$(written /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml)"
for line in 'api_key: bouncer-key' 'api_url: http://127.0.0.1:8080/' 'mode: nftables' 'deny_action: DROP' 'disable_ipv6: false' \
            '  - input' '  - forward' 'insecure_skip_verify: false'; do
    grep -Fqx -- "$line" <<< "$config" || fail "The bouncer configuration lacks: $line"
done
python3 -c 'import sys, yaml; c = yaml.safe_load(sys.stdin); assert c["nftables"]["ipv4"]["enabled"] and c["nftables"]["ipv6"]["enabled"]' \
    <<< "$config" || fail 'The bouncer configuration is not valid YAML with both address families'

# Fail2ban follows the hardened SSH port. The jail on the host is the one written
# last here, never this machine's.
sudo() { case "$1" in cat) cat "$STATE/${2//\//_}" 2>/dev/null ;; *) "$@" ;; esac; }
HARDENED_SSH_PORT=2222
write_fail2ban_config
jail="$(written /etc/fail2ban/jail.local)"
for line in 'port = 2222' 'enabled = true' 'banaction = ufw' 'maxretry = 3' 'bantime.increment = true' \
            'ignoreip = 127.0.0.1/8 ::1'; do
    grep -Fqx "$line" <<< "$jail" || fail "The Fail2ban jail lacks: $line"
done
# The administrator's usual address is never banned, and a rerun without the input
# keeps it; an empty input clears it.
FAIL2BAN_IGNORE_IPS=$'203.0.113.7  2001:db8::/48\n198.51.100.0/24' write_fail2ban_config
grep -Fqx 'ignoreip = 127.0.0.1/8 ::1 203.0.113.7 2001:db8::/48 198.51.100.0/24' <<< "$(written /etc/fail2ban/jail.local)" || \
    fail "The Fail2ban jail does not ignore the configured addresses: $(grep '^ignoreip' "$STATE/_etc_fail2ban_jail.local")"
(unset FAIL2BAN_IGNORE_IPS; write_fail2ban_config)
grep -Fqx 'ignoreip = 127.0.0.1/8 ::1 203.0.113.7 2001:db8::/48 198.51.100.0/24' <<< "$(written /etc/fail2ban/jail.local)" || \
    fail 'A rerun without FAIL2BAN_IGNORE_IPS drops the ignored addresses'
FAIL2BAN_IGNORE_IPS='' write_fail2ban_config
grep -Fqx 'ignoreip = 127.0.0.1/8 ::1' <<< "$(written /etc/fail2ban/jail.local)" || fail 'An empty FAIL2BAN_IGNORE_IPS does not clear the list'
for bad in example.com 300.1.1.1 203.0.113.0/0 203.0.113.0/33 '203.0.113.7;x' 2001:db8::/129 '*'; do
    if (FAIL2BAN_IGNORE_IPS="$bad" write_fail2ban_config) 2>/dev/null; then fail "FAIL2BAN_IGNORE_IPS='$bad' is accepted"; fi
done
grep -Fqx 'ignoreip = 127.0.0.1/8 ::1' <<< "$(written /etc/fail2ban/jail.local)" || fail 'A refused FAIL2BAN_IGNORE_IPS changed the jail'
# A client that cannot agree on algorithms (an administrator's SFTP panel after the
# post-quantum key exchange) is not counted toward a ban; password failures are.
grep -Fqx 'ignoreregex = no matching (?:key exchange method|host key type|cipher|MAC|compression method) found' <<< "$jail" || \
    fail 'Fail2ban counts key exchange mismatches as attacks'
if command -v fail2ban-regex >/dev/null; then
    # Only the packaged filters: given a filter name, fail2ban-regex also reads the
    # host's jail.local, whose own ignoreregex would come on top of this one.
    mkdir "$STATE/fail2ban"
    cp -r /etc/fail2ban/filter.d "$STATE/fail2ban/"
    sample="$STATE/sshd.log"
    printf '%s\n' \
        'Dec  6 13:01:01 n sshd[1]: Unable to negotiate with 203.0.113.7 port 5: no matching key exchange method found. Their offer: curve25519-sha256 [preauth]' \
        'Dec  6 13:01:03 n sshd[3]: Failed password for zaid from 198.51.100.9 port 4 ssh2' > "$sample"
    counted="$(fail2ban-regex -c "$STATE/fail2ban" "$sample" 'sshd[mode=aggressive]' "$(sed -n 's/^ignoreregex = //p' <<< "$jail")" | sed -n 's/^Lines: .*, \([0-9]*\) matched.*/\1/p')"
    [[ "$counted" == 1 ]] || fail "fail2ban-regex counts $counted lines, not just the password failure"
fi
write_crowdsec_ssh_negotiation_whitelist
whitelist="$(written /etc/crowdsec/parsers/s02-enrich/swirl-cloud-ssh-negotiation.yaml)"
grep -Fq 'evt.Line.Raw contains "Unable to negotiate with" && evt.Line.Raw contains "no matching"' <<< "$whitelist" || \
    fail 'CrowdSec counts key exchange mismatches as attacks'
grep -q 'write_crowdsec_ssh_negotiation_whitelist' "$SCRIPT_DIR/configure-node-security.sh" || fail 'The whitelist is never written'

# Log acquisition replaces the package's single file with the managed ones.
write_crowdsec_acquisitions
grep -Fqx '  - /var/log/auth.log' <<< "$(written /etc/crowdsec/acquis.d/setup.sshd.yaml)" || fail 'SSH logs are not acquired'
grep -Fqx '  - /var/log/syslog' <<< "$(written /etc/crowdsec/acquis.d/setup.linux.yaml)" || fail 'System logs are not acquired'

printf '[PASS] Intrusion prevention configuration\n'
