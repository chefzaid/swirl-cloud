#!/usr/bin/env bash
# shellcheck disable=SC2034 # APT_UPDATED is shared with configure-node-security.sh.
# CrowdSec and Fail2ban packages and configuration files for
# configure-node-security.sh, which provides logging and root-file helpers.

ensure_crowdsec_repo() {
  local candidate

  # Ubuntu's universe ships an old crowdsec but no firewall bouncer; only the
  # CrowdSec repository has the bouncer, and with it a current crowdsec.
  candidate="$(apt-cache policy crowdsec-firewall-bouncer-nftables 2>/dev/null | awk '/Candidate:/ {candidate=$2} END {print candidate}')"
  if [[ -n "$candidate" && "$candidate" != "(none)" ]]; then
    return 0
  fi

  info "Installing CrowdSec package repository..."
  ensure_packages ca-certificates curl gpg
  curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 https://install.crowdsec.net | sudo sh >/dev/null
  APT_UPDATED=false
}

ensure_crowdsec_collection() {
  local collection="$1"

  # The raw listing is CSV with a header: name,status,version,description.
  if sudo cscli collections list -o raw 2>/dev/null | awk -F, -v target="$collection" 'NR > 1 && $1 == target {found=1} END {exit(found ? 0 : 1)}'; then
    return 0
  fi

  info "Installing CrowdSec collection ${collection}..."
  sudo cscli collections install "$collection" >/dev/null
}

# An address or network exempt from bans: IPv4 or IPv6, optional prefix.
ban_exempt_entry_valid() {
  local entry="$1" address="${1%/*}" prefix max

  if valid_ipv4 "$address"; then
    max=32
  elif [[ "$address" =~ ^[0-9A-Fa-f:]+$ && "$address" == *:*:* ]]; then
    max=128
  else
    return 1
  fi
  [[ "$entry" == */* ]] || return 0
  prefix="${entry#*/}"
  [[ "$prefix" =~ ^[0-9]{1,3}$ ]] && (( 10#$prefix >= 1 && 10#$prefix <= max ))
}

# BAN_EXEMPT_IPS lists, space-separated, the addresses or networks neither
# Fail2ban nor CrowdSec ever bans, such as the administrator's usual address; any
# other address of the administrator's is banned like a stranger's. Unset, a
# rerun keeps the jail's current list; set but empty, it clears the list. The
# value stays on the host, never in this repository.
resolve_ban_exempt_ips() {
  local entries entry
  local -a list=()

  if [[ -v BAN_EXEMPT_IPS ]]; then
    entries="$BAN_EXEMPT_IPS"
  else
    entries="$(sudo cat /etc/fail2ban/jail.local 2>/dev/null | sed -n 's|^ignoreip = 127\.0\.0\.1/8 ::1||p' | head -n 1 || true)"
  fi
  read -r -a list <<< "${entries//$'\n'/ }"
  for entry in "${list[@]}"; do
    ban_exempt_entry_valid "$entry" || \
      err "BAN_EXEMPT_IPS must list IPv4 or IPv6 addresses or networks, space-separated: $entry"
  done
  BAN_EXEMPT_IPS="${list[*]}"
}

write_fail2ban_config() {
  resolve_ban_exempt_ips
  backup_file_if_exists /etc/fail2ban/jail.local
  write_root_file /etc/fail2ban/jail.local <<EOF
# Managed by scripts/configure-node-security.sh
[DEFAULT]
# Never banned: loopback (the node's own addresses through ignoreself) and
# BAN_EXEMPT_IPS.
ignoreip = 127.0.0.1/8 ::1${BAN_EXEMPT_IPS:+ $BAN_EXEMPT_IPS}
# Stricter SSH brute-force policy: fewer attempts, longer observation window,
# longer bans, and exponential repeat-offender escalation.
bantime = 24h
bantime.increment = true
bantime.factor = 2
bantime.rndtime = 10m
bantime.maxtime = 30d
findtime = 1h
maxretry = 3
backend = systemd
usedns = warn
banaction = ufw

[sshd]
enabled = true
port = $HARDENED_SSH_PORT
filter = sshd[mode=aggressive]
# A client that cannot agree on key exchange, cipher, MAC or host key type is
# missing a capability, not guessing a password: the post-quantum key exchange
# (ADR 0038) made the administrator's own client fail here and ban its address.
ignoreregex = no matching (?:key exchange method|host key type|cipher|MAC|compression method) found
backend = systemd
journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd
EOF
}

# CrowdSec's SSH parser counts the same negotiation failures as failed logins;
# they never carry a password, so they do not feed its brute-force scenarios.
write_crowdsec_ssh_negotiation_whitelist() {
  backup_file_if_exists /etc/crowdsec/parsers/s02-enrich/swirl-cloud-ssh-negotiation.yaml
  write_root_file /etc/crowdsec/parsers/s02-enrich/swirl-cloud-ssh-negotiation.yaml <<'EOF'
# Managed by scripts/configure-node-security.sh
name: swirl-cloud/ssh-negotiation-whitelist
description: "An SSH client that cannot agree on key exchange or algorithms is not guessing a password"
whitelist:
  reason: "SSH algorithm negotiation failure (client capability, not authentication)"
  expression:
    - evt.Line.Raw contains "Unable to negotiate with" && evt.Line.Raw contains "no matching"
EOF
}

# CrowdSec never bans BAN_EXEMPT_IPS either. A central allowlist, unlike a parser
# whitelist, also covers the community blocklist and manual decisions; it is made
# to hold exactly BAN_EXEMPT_IPS. A decision already in force on a newly exempt
# address is deleted, since the allowlist only stops new ones.
CROWDSEC_BAN_EXEMPT_ALLOWLIST=swirl-cloud-ban-exempt

reconcile_crowdsec_ban_exemptions() {
  local name="$CROWDSEC_BAN_EXEMPT_ALLOWLIST" lists="" attempt entry
  local -a wanted=() present=()

  resolve_ban_exempt_ips
  read -r -a wanted <<< "$BAN_EXEMPT_IPS"
  # The local API may still be starting after the restart.
  for attempt in $(seq 15); do
    lists="$(sudo cscli allowlists list -o raw 2>/dev/null)" && break
    lists=""
    sleep 2
  done
  [[ -n "$lists" ]] || err "Unable to read CrowdSec's allowlists"
  if ! awk -F, -v name="$name" 'NR > 1 && $1 == name {found=1} END {exit(found ? 0 : 1)}' <<< "$lists"; then
    sudo cscli allowlists create "$name" -d "Never banned: BAN_EXEMPT_IPS of scripts/configure-node-security.sh" >/dev/null
  fi
  mapfile -t present < <(sudo cscli allowlists inspect "$name" -o raw | awk -F, -v name="$name" 'NR > 1 && $1 == name {print $3}')
  for entry in "${present[@]}"; do
    [[ " ${wanted[*]} " == *" $entry "* ]] || sudo cscli allowlists remove "$name" "$entry" >/dev/null
  done
  for entry in "${wanted[@]}"; do
    [[ " ${present[*]} " != *" $entry "* ]] || continue
    sudo cscli allowlists add "$name" "$entry" -d BAN_EXEMPT_IPS >/dev/null
    if [[ "$entry" == */* ]]; then
      sudo cscli decisions delete --range "$entry" >/dev/null
    else
      sudo cscli decisions delete --ip "$entry" >/dev/null
    fi
  done
}

write_crowdsec_profiles() {
  backup_file_if_exists /etc/crowdsec/profiles.yaml
  write_root_file /etc/crowdsec/profiles.yaml <<'EOF'
name: default_ip_remediation
#debug: true
filters:
 - Alert.Remediation == true && Alert.GetScope() == "Ip"
decisions:
 - type: ban
   duration: 7d
# notifications:
#   - slack_default  # Set the webhook in /etc/crowdsec/notifications/slack.yaml before enabling this.
#   - splunk_default # Set the splunk url and token in /etc/crowdsec/notifications/splunk.yaml before enabling this.
#   - http_default   # Set the required http parameters in /etc/crowdsec/notifications/http.yaml before enabling this.
#   - email_default  # Set the required email parameters in /etc/crowdsec/notifications/email.yaml before enabling this.
on_success: break
---
name: default_range_remediation
#debug: true
filters:
 - Alert.Remediation == true && Alert.GetScope() == "Range"
decisions:
 - type: ban
   duration: 7d
# notifications:
#   - slack_default  # Set the webhook in /etc/crowdsec/notifications/slack.yaml before enabling this.
#   - splunk_default # Set the splunk url and token in /etc/crowdsec/notifications/splunk.yaml before enabling this.
#   - http_default   # Set the required http parameters in /etc/crowdsec/notifications/http.yaml before enabling this.
#   - email_default  # Set the required email parameters in /etc/crowdsec/notifications/email.yaml before enabling this.
on_success: break
EOF
}

write_crowdsec_ssh_time_based_scenario() {
  backup_file_if_exists /etc/crowdsec/scenarios/ssh-time-based-bf.yaml
  write_root_file /etc/crowdsec/scenarios/ssh-time-based-bf.yaml <<'EOF'
# ssh time-based bruteforce with false positive reduction
type: conditional
name: crowdsecurity/ssh-time-based-bf
description: "Detect time-based ssh bruteforce attempts that evade rate limiting (with false positive reduction)"
filter: "evt.Meta.service == 'ssh' && evt.Meta.log_type in ['ssh_failed-auth', 'auth_success']"
groupby: evt.Meta.source_ip
capacity: -1
cancel_on: "evt.Meta.log_type == 'auth_success'"
condition: |
    let failedAuths = filter(queue.Queue, {#.Meta.log_type == 'ssh_failed-auth'});
    len(failedAuths) >= 4 &&
    MedianInterval(map(failedAuths[-4:], {#.Time})) > duration("10m")
leakspeed: 2h
blackhole: 5m
reprocess: true
labels:
  service: ssh
  behavior: "ssh:bruteforce"
  spoofable: 0
  confidence: 3
  classification:
    - attack.T1110
  label: "SSH Time-Based Bruteforce"
  remediation: true
---
# ssh user-enum time-based with false positive reduction
type: conditional
name: crowdsecurity/ssh-time-based-bf_user-enum
description: "Detect time-based ssh user enum bruteforce attempts (with false positive reduction)"
filter: "evt.Meta.service == 'ssh' && evt.Meta.log_type in ['ssh_failed-auth', 'auth_success']"
groupby: evt.Meta.source_ip
distinct: evt.Meta.target_user
capacity: -1
cancel_on: "evt.Meta.log_type == 'auth_success'"
condition: |
    let failedAuths = filter(queue.Queue, {#.Meta.log_type == 'ssh_failed-auth'});
    len(failedAuths) >= 4 &&
    MedianInterval(map(failedAuths[-4:], {#.Time})) > duration("10m")
leakspeed: 2h
blackhole: 5m
reprocess: true
labels:
  service: ssh
  behavior: "ssh:bruteforce"
  spoofable: 0
  confidence: 3
  classification:
    - attack.T1589
    - attack.T1110
  label: "SSH Time-Based User Enumeration"
  remediation: true
EOF
}

configure_crowdsec_inotify_limits() {
  write_root_file /etc/sysctl.d/99-crowdsec-inotify.conf <<'EOF'
# Managed by scripts/configure-node-security.sh
# Allow CrowdSec and container-heavy workloads to create enough filesystem watches.
fs.inotify.max_user_instances = 1024
fs.inotify.max_user_watches = 1048576
EOF

  sudo sysctl -w fs.inotify.max_user_instances=1024 >/dev/null
  sudo sysctl -w fs.inotify.max_user_watches=1048576 >/dev/null
}

write_crowdsec_acquisitions() {
  backup_file_if_exists /etc/crowdsec/acquis.d/setup.linux.yaml
  backup_file_if_exists /etc/crowdsec/acquis.d/setup.sshd.yaml
  backup_file_if_exists /etc/crowdsec/acquis.yaml
  sudo rm -f /etc/crowdsec/acquis.yaml

  write_root_file /etc/crowdsec/acquis.d/setup.linux.yaml <<'EOF'
# Managed by scripts/configure-node-security.sh
filenames:
  - /var/log/messages
  - /var/log/syslog
  - /var/log/kern.log
labels:
  type: syslog
  source: file
EOF

  write_root_file /etc/crowdsec/acquis.d/setup.sshd.yaml <<'EOF'
# Managed by scripts/configure-node-security.sh
filenames:
  - /var/log/auth.log
  - /var/log/secure
labels:
  type: syslog
  source: file
EOF
}

# Succeeds when the local API accepts the key. The header goes through stdin so the
# key never appears in the process list; the API may still be starting.
crowdsec_bouncer_key_valid() {
  local code attempt
  for attempt in $(seq 15); do
    code="$(curl -s --connect-timeout 5 --max-time 15 -o /dev/null -w '%{http_code}' -H @- http://127.0.0.1:8080/v1/decisions <<< "X-Api-Key: $1" || true)"
    case "$code" in
      200) return 0 ;;
      401|403) return 1 ;;
    esac
    sleep 2
  done
  return 1
}

get_crowdsec_bouncer_api_key() {
  local config_path="/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"
  local api_key=""
  local bouncer_name=""

  if sudo test -f "$config_path"; then
    api_key="$(sudo awk -F': ' '$1=="api_key"{gsub(/"/,"",$2); print $2; exit}' "$config_path")"
  fi

  # The package leaves a <API_KEY> placeholder when it cannot register a bouncer
  # itself; reuse only a key the local API accepts.
  if [[ -n "$api_key" ]] && ! crowdsec_bouncer_key_valid "$api_key"; then
    api_key=""
  fi

  if [[ -z "$api_key" ]]; then
    bouncer_name="swirl-cloud-$(hostname -s)-firewall-bouncer-$(date +%s)"
    api_key="$(sudo cscli bouncers add "$bouncer_name" -o raw 2>/dev/null || true)"
  fi

  [[ -n "$api_key" ]] || err "Unable to determine CrowdSec bouncer API key"
  printf '%s\n' "$api_key"
}

write_crowdsec_bouncer_config() {
  local api_key="$1"

  backup_file_if_exists /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
  # The LAPI key reads every decision and acts as this node's bouncer: root only.
  write_root_file /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml 0600 <<EOF
# Managed by scripts/configure-node-security.sh
mode: nftables
update_frequency: 10s
log_mode: file
log_dir: /var/log/
log_level: info
log_compression: true
log_max_size: 100
log_max_backups: 3
log_max_age: 30
api_url: http://127.0.0.1:8080/
api_key: ${api_key}
insecure_skip_verify: false
disable_ipv6: false
deny_action: DROP
deny_log: false
supported_decisions_types:
  - ban
blacklists_ipv4: crowdsec-blacklists
blacklists_ipv6: crowdsec6-blacklists
ipset_type: nethash
iptables_chains:
  - INPUT
iptables_add_rule_comments: true
nftables:
  ipv4:
    enabled: true
    set-only: false
    table: crowdsec
    chain: crowdsec-chain
    priority: -10
  ipv6:
    enabled: true
    set-only: false
    table: crowdsec6
    chain: crowdsec6-chain
    priority: -10
nftables_hooks:
  - input
  - forward
pf:
  anchor_name: ""
prometheus:
  enabled: false
  listen_addr: 127.0.0.1
  listen_port: 60601
EOF
}
