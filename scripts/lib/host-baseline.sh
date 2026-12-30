#!/usr/bin/env bash
# Firewall-independent host hardening for configure-node-security.sh: SSH,
# banners, packages, kernel, audit, integrity scans, metrics and log retention.
# Callers provide logging and root-file helpers.

# Hybrid post-quantum key exchanges (ADR 0038), in OpenSSH's order. OpenSSH 8.5
# and later, PuTTY 0.78 and later (and MobaXterm's MoTTY) offer one of them.
SSH_POST_QUANTUM_KEX=(mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com)

# The installed OpenSSH's post-quantum key exchanges, comma-separated; fails when
# it has none.
ssh_post_quantum_kex() {
  local supported algorithm
  local -a offered=()
  supported="$(ssh -Q kex 2>/dev/null)" || return 1
  for algorithm in "${SSH_POST_QUANTUM_KEX[@]}"; do
    if grep -Fqx "$algorithm" <<< "$supported"; then offered+=("$algorithm"); fi
  done
  ((${#offered[@]} > 0)) || return 1
  (IFS=,; printf '%s\n' "${offered[*]}")
}

_resolve_sshd_kex_and_ca() {
  local config_path="$1" kex_var="$2" ca_var="$3"
  local kex current_ssh_cfg=""
  local fallback="${SSH_CLASSICAL_KEX_FALLBACK:-}"
  local ca_keys="${SSH_TRUSTED_USER_CA_KEYS_FILE:-}"

  # A session recorded today must not reveal its password to a future quantum
  # computer, so classical key exchange is refused.
  kex="$(ssh_post_quantum_kex)" || \
    err "This OpenSSH offers no post-quantum key exchange; upgrade it to 8.5 or later before hardening SSH"
  # SSH_CLASSICAL_KEX_FALLBACK=true also admits curve25519 after the hybrids, for
  # a client that has none (an SFTP panel, an older terminal), at the cost of
  # classical key exchange for that client. Unset, a rerun keeps the server's
  # current choice, so it never locks out a client that works today.
  if [[ -z "$fallback" || -z "$ca_keys" ]]; then
    current_ssh_cfg="$(sudo cat "$config_path" 2>/dev/null || true)"
  fi
  if [[ -z "$fallback" ]]; then
    if grep -Eq '^KexAlgorithms .*curve25519-sha256' <<< "$current_ssh_cfg"; then fallback=true; else fallback=false; fi
  fi
  [[ "$fallback" =~ ^(true|false)$ ]] || err "SSH_CLASSICAL_KEX_FALLBACK must be true or false"
  if [[ "$fallback" == true ]]; then kex+=",curve25519-sha256,curve25519-sha256@libssh.org"; fi

  # Opt-in Vault SSH User CA trust (TODO §46): unset keeps any existing CA line
  # on reruns; "none" removes it; an absolute path validates and enables
  # TrustedUserCAKeys + LogLevel VERBOSE (so every certificate Key ID is logged).
  if [[ -z "$ca_keys" ]]; then
    ca_keys="$(sed -n '/^TrustedUserCAKeys /{s/^TrustedUserCAKeys //p;q;}' <<< "$current_ssh_cfg")"
  elif [[ "$ca_keys" == "none" ]]; then
    ca_keys=""
  fi
  if [[ -n "$ca_keys" ]]; then
    [[ "$ca_keys" =~ ^/[A-Za-z0-9._/-]{1,255}$ && "$ca_keys" != *".."* && "$ca_keys" != *"//"* ]] || \
      err "SSH_TRUSTED_USER_CA_KEYS_FILE must be a clean absolute path without whitespace or '..': $ca_keys"
    sudo test -f "$ca_keys" || \
      err "SSH_TRUSTED_USER_CA_KEYS_FILE does not exist on host: $ca_keys"
  fi
  printf -v "$kex_var" '%s' "$kex"
  printf -v "$ca_var" '%s' "$ca_keys"
}

configure_sshd() {
  local config_path="/etc/ssh/sshd_config.d/40-swirl-cloud-hardening.conf"
  local backup_path="/var/backups/swirl-cloud/config${config_path}.bak"
  local sshd_kex="" sshd_ca_keys=""

  [[ "$SSH_ALLOWED_USERS" =~ ^[a-zA-Z0-9_.@-]+([[:space:]]+[a-zA-Z0-9_.@-]+)*$ ]] || \
    err "SSH_ALLOWED_USERS must be a space-separated list of local usernames"
  _resolve_sshd_kex_and_ca "$config_path" sshd_kex sshd_ca_keys

  backup_file_if_exists "$config_path"
  {
    cat <<EOF
# Managed by scripts/configure-node-security.sh
PasswordAuthentication yes
PermitRootLogin no
MaxAuthTries 3
LoginGraceTime 30
AllowUsers $SSH_ALLOWED_USERS
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
DisableForwarding yes
PermitUserRC no
MaxStartups 10:30:30
PerSourceMaxStartups 3
KexAlgorithms $sshd_kex
EOF
    if [[ -n "$sshd_ca_keys" ]]; then
      printf 'TrustedUserCAKeys %s\nLogLevel VERBOSE\n' "$sshd_ca_keys"
    fi
  } | write_root_file "$config_path" 0600

  if ! sudo sshd -t; then
    if sudo test -f "$backup_path"; then
      sudo cp "$backup_path" "$config_path"
    else
      sudo rm -f "$config_path"
    fi
    err "Refusing to reload SSH because the hardened configuration failed validation"
  fi
  sudo systemctl reload ssh
}

configure_login_banner() {
  local path
  for path in /etc/issue /etc/issue.net; do
    backup_file_if_exists "$path"
    write_root_file "$path" 0644 <<'EOF'
Authorized access only. Activity on this system is monitored and recorded.
Disconnect immediately if you are not an authorized user.
EOF
  done
}

# Lynis DEB-0280, DEB-0811, PKGS-7370 and PKGS-7394. apt-listchanges uses the
# text frontend so interactive APT runs never stop in a pager.
configure_package_audit_tools() {
  printf '%s\n' 'apt-listchanges apt-listchanges/frontend select text' | sudo debconf-set-selections
  ensure_packages libpam-tmpdir apt-listchanges debsums apt-show-versions
  if ! sudo grep -Eq '^frontend[[:space:]]*=[[:space:]]*text$' /etc/apt/listchanges.conf 2>/dev/null; then
    sudo env DEBIAN_FRONTEND=noninteractive dpkg-reconfigure apt-listchanges >/dev/null
  fi
  # Weekly report-only package checksum verification; findings go to syslog.
  edit_root_file /etc/default/debsums 's/^CRON_CHECK=.*/CRON_CHECK=weekly/'
}

# Lynis PKGS-7346. Kernel updates leave config-only ("rc") packages behind.
# Other rc packages may be kept on purpose and are left alone.
purge_residual_kernel_packages() {
  local -a residual=()
  mapfile -t residual < <(dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 2>/dev/null | \
    awk '$1 == "rc" && $2 ~ /^linux-(image|modules|modules-extra|main-modules-zfs|headers)-[0-9]/ {print $2}')
  if [[ ${#residual[@]} -gt 0 ]]; then
    info "Purging configuration left by ${#residual[@]} removed kernel package(s)."
    sudo env DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq "${residual[@]}" >/dev/null
  fi
}

# Lynis AUTH-9262. pam_pwquality applies only to password changes, not to
# existing passwords, key login or service accounts.
configure_password_quality() {
  ensure_packages libpam-pwquality
  write_root_file /etc/security/pwquality.conf.d/90-swirl-cloud.conf <<'EOF'
# Managed by scripts/configure-node-security.sh
minlen = 12
dictcheck = 1
usercheck = 1
EOF
}

# Lynis KRNL-6000, limited to values that Kubernetes does not depend on.
# Deliberately unchanged: ip_forward and rp_filter (pod routing), modules_disabled
# (CNI, iSCSI and Longhorn load modules), sysrq (console recovery), suid_dumpable
# (owned by apport) and log_martians (every new pod sandbox logs benign martians).
configure_kernel_hardening() {
  write_root_file /etc/sysctl.d/90-swirl-cloud-hardening.conf <<'EOF'
# Managed by scripts/configure-node-security.sh
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
fs.protected_fifos = 2
fs.protected_regular = 2
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
EOF
  sudo sysctl -q -p /etc/sysctl.d/90-swirl-cloud-hardening.conf
}

# Lynis NETW-3200: rare protocols no platform workload or Service uses. USB
# storage stays available because remote consoles attach recovery media as USB.
configure_unused_protocol_modules() {
  write_root_file /etc/modprobe.d/swirl-cloud-unused-protocols.conf <<'EOF'
# Managed by scripts/configure-node-security.sh
blacklist dccp
install dccp /bin/false
blacklist rds
install rds /bin/false
blacklist sctp
install sctp /bin/false
blacklist tipc
install tipc /bin/false
EOF
}

# Lynis FILE-7524: root-only scheduler and SSH daemon configuration. Packaged
# paths get a dpkg statoverride so package upgrades keep the restricted mode.
configure_restricted_file_modes() {
  local mode path current owner group current_mode
  while read -r mode path; do
    sudo test -e "$path" || continue
    if dpkg -S "$path" >/dev/null 2>&1; then
      current="$(sudo dpkg-statoverride --list "$path" || true)"
      read -r owner group current_mode _ <<< "$current"
      if [[ "$owner" != root || "$group" != root || -z "$current_mode" ]] || \
          (( 8#$current_mode != 8#$mode )); then
        [[ -z "$current" ]] || sudo dpkg-statoverride --remove "$path" >/dev/null
        sudo dpkg-statoverride --update --add root root "$mode" "$path"
      fi
    fi
    sudo chown root:root "$path"
    sudo chmod "$mode" "$path"
  done <<'EOF'
0600 /etc/crontab
0600 /etc/ssh/sshd_config
0700 /etc/cron.d
0700 /etc/cron.hourly
0700 /etc/cron.daily
0700 /etc/cron.weekly
0700 /etc/cron.monthly
EOF
}

# Accepted Lynis findings. Each entry skips only the named check or value, so a
# new gap in the same test is still reported. Review every entry by its date.
configure_lynis_accepted_findings() {
  write_root_file /etc/lynis/custom.prf <<'EOF'
# Managed by scripts/configure-node-security.sh
# Accepted Lynis findings. Owner: platform administrators. Review by 2027-04-04.
# AUTH-9230: yescrypt hashing is stronger than the SHA-512 rounds this test reads.
skip-test=AUTH-9230
# AUTH-9328: UMASK 027 would make sudo/cron files and workspace sources group-only,
# breaking image COPY for non-root containers; user-private groups isolate users.
skip-test=AUTH-9328
# AUTH-9282/AUTH-9286: no forced periodic password change (NIST SP 800-63B: verifiers
# shall not require it); a password changes when it may be compromised. pam_pwquality
# (AUTH-9262) checks new ones, and service accounts have no password to age.
skip-test=AUTH-9282
skip-test=AUTH-9286
# BOOT-5122: a GRUB password blocks remote console recovery.
skip-test=BOOT-5122
# FILE-6310: separate /home and /var partitions require reinstalling the host.
skip-test=FILE-6310
# USB-1000: remote consoles attach recovery media as USB storage.
skip-test=USB-1000
# LOGG-2154: Fluent Bit forwards the journal to Elasticsearch; Lynis only detects
# syslog-daemon forwarding. An off-host copy needs the Elasticsearch snapshot
# repository (TODO §14/§16).
skip-test=LOGG-2154
# SSH-7408: port 22 is kept for tooling; MaxSessions 4 leaves room for automation.
skip-test=SSH-7408:port
skip-test=SSH-7408:maxsessions
# KRNL-6000: Kubernetes routes pods (forwarding, loose rp_filter) and loads CNI,
# iSCSI and Longhorn modules; SysRq stays for console recovery; apport owns
# suid_dumpable; every new pod sandbox logs a benign martian.
skip-test=KRNL-6000:net.ipv4.conf.all.forwarding
skip-test=KRNL-6000:net.ipv4.conf.all.rp_filter
skip-test=KRNL-6000:kernel.modules_disabled
skip-test=KRNL-6000:kernel.sysrq
skip-test=KRNL-6000:fs.suid_dumpable
skip-test=KRNL-6000:net.ipv4.conf.all.log_martians
skip-test=KRNL-6000:net.ipv4.conf.default.log_martians
# HRDN-7230: host file integrity and malware/vulnerability scanning are covered by
# AIDE, debsums, auditd, Trivy and ClamAV; legacy rkhunter is retired.
skip-test=HRDN-7230
EOF
}

# Lynis SSH-7408 session options for every node. Client-alive probes detect dead
# sessions instead of TCP keepalives; a reload keeps existing sessions open.
configure_ssh_session_limits() {
  local config_path=/etc/ssh/sshd_config.d/41-swirl-cloud-sessions.conf
  local previous=""

  sudo test -f "$config_path" && previous="$(sudo cat "$config_path")"
  write_root_file "$config_path" 0600 <<'EOF'
# Managed by scripts/configure-node-security.sh
ClientAliveInterval 300
ClientAliveCountMax 2
TCPKeepAlive no
MaxSessions 4
LogLevel VERBOSE
EOF
  if ! sudo sshd -t; then
    if [[ -n "$previous" ]]; then
      printf '%s\n' "$previous" | write_root_file "$config_path" 0600
    else
      sudo rm -f "$config_path"
    fi
    err "Refusing to reload SSH because the session configuration failed validation"
  fi
  if [[ "$(sudo cat "$config_path")" != "$previous" ]] && systemctl is-active --quiet ssh; then
    sudo systemctl reload ssh
  fi
}

# node-exporter reads host metrics (such as the Lynis run) from here; the
# directory exists on every node so the collector never errors. Both levels are
# named: install -d gives a missing parent the installer's umask 077 (0700), which
# node-exporter (UID 65534) cannot traverse, and a rerun repairs an existing one.
configure_metrics_textfile_directory() {
  sudo install -d -o root -g root -m 0755 /var/lib/node_exporter /var/lib/node_exporter/textfile_collector
}

# Unattended upgrades never reboot. Export the pending-reboot flag so
# Prometheus can alert when a reboot stays outstanding.
configure_reboot_required_metrics() {
  write_root_file /usr/local/sbin/swirl-cloud-reboot-metrics 0755 <<'EOF'
#!/bin/bash
# Managed by scripts/configure-node-security.sh
set -euo pipefail
metrics_dir=/var/lib/node_exporter/textfile_collector
metrics_file="$metrics_dir/swirl_cloud_reboot.prom"
flag=/var/run/reboot-required
required=0
since=0
temporary=""
trap 'rm -f -- "${temporary:-}"' EXIT
if [[ -e "$flag" ]]; then
  required=1
  # Later updates rewrite the flag; keep the first time this reboot was seen.
  if [[ -r "$metrics_file" ]]; then
    since="$(awk '$1 == "swirl_cloud_reboot_required_since_timestamp_seconds" {print $2}' "$metrics_file")"
  fi
  [[ "$since" =~ ^[1-9][0-9]*$ ]] || since="$(stat -c %Y "$flag")"
fi
temporary="$(mktemp "$metrics_dir/.swirl_cloud_reboot.XXXXXX")"
{
  printf '# HELP swirl_cloud_reboot_required Whether installed updates require a reboot.\n'
  printf '# TYPE swirl_cloud_reboot_required gauge\n'
  printf 'swirl_cloud_reboot_required %s\n' "$required"
  printf '# HELP swirl_cloud_reboot_required_since_timestamp_seconds When the pending reboot was first requested, or 0.\n'
  printf '# TYPE swirl_cloud_reboot_required_since_timestamp_seconds gauge\n'
  printf 'swirl_cloud_reboot_required_since_timestamp_seconds %s\n' "$since"
} > "$temporary"
chmod 0644 "$temporary"
mv -f "$temporary" "$metrics_file"
# Security updates apt would install and has not. unattended-upgrades installs them
# every day, so a count that stays above zero for days means patching stopped; the
# time it first rose is kept until it falls back to zero. Nothing is written when
# apt cannot tell (no apt, or the simulation failed).
updates_file="$metrics_dir/swirl_cloud_security_updates.prom"
if command -v apt-get >/dev/null 2>&1 && simulation="$(apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null)"; then
  pending="$(grep -c '^Inst .*-security' <<< "$simulation" || true)"
  pending_since=0
  if (( pending > 0 )); then
    if [[ -r "$updates_file" ]]; then
      pending_since="$(awk '$1 == "swirl_cloud_security_updates_pending_since_timestamp_seconds" {print $2}' "$updates_file")"
    fi
    [[ "$pending_since" =~ ^[1-9][0-9]*$ ]] || pending_since="$(date +%s)"
  fi
  temporary="$(mktemp "$metrics_dir/.swirl_cloud_updates.XXXXXX")"
  {
    printf '# HELP swirl_cloud_security_updates_pending Security updates apt would install that are not installed.\n'
    printf '# TYPE swirl_cloud_security_updates_pending gauge\n'
    printf 'swirl_cloud_security_updates_pending %s\n' "$pending"
    printf '# HELP swirl_cloud_security_updates_pending_since_timestamp_seconds Since when security updates have been pending, or 0.\n'
    printf '# TYPE swirl_cloud_security_updates_pending_since_timestamp_seconds gauge\n'
    printf 'swirl_cloud_security_updates_pending_since_timestamp_seconds %s\n' "$pending_since"
  } > "$temporary"
  chmod 0644 "$temporary"
  mv -f "$temporary" "$updates_file"
fi
EOF
  write_root_file /etc/systemd/system/swirl-cloud-reboot-metrics.service <<'EOF'
[Unit]
Description=Export the Swirl Cloud pending-reboot state for node-exporter

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/swirl-cloud-reboot-metrics
EOF
  write_root_file /etc/systemd/system/swirl-cloud-reboot-metrics.timer <<'EOF'
[Unit]
Description=Refresh the Swirl Cloud pending-reboot metric

[Timer]
OnBootSec=2min
OnUnitActiveSec=15min

[Install]
WantedBy=timers.target
EOF
  sudo systemctl daemon-reload
  sudo systemctl enable --now swirl-cloud-reboot-metrics.timer >/dev/null
  sudo systemctl start swirl-cloud-reboot-metrics.service
}

# Lynis ACCT-9622/9628: process accounting and a small, watch-based audit rule
# set. Execve and time syscalls are not audited: CI pods and chrony would flood
# the log. Rules stay mutable (no -e 2) so reconciliation never needs a reboot;
# a full audit disk suspends auditing instead of halting the node.
configure_host_audit() {
  ensure_packages auditd acct
  write_root_file /etc/audit/rules.d/50-swirl-cloud.rules 0640 <<'EOF'
## Managed by scripts/configure-node-security.sh
## containerd/runc load a BPF device filter per container; skip those records.
-a never,exclude -F msgtype=BPF
## Ubuntu 26.04's who AppArmor profile denies the Rust coreutils binary reading
## /etc/passwd; SSH clients that poll who each second flood the log otherwise.
-a never,exclude -F exe=/usr/lib/cargo/bin/coreutils/who
-a always,exit -F path=/etc/passwd -F perm=wa -k identity
-a always,exit -F path=/etc/group -F perm=wa -k identity
-a always,exit -F path=/etc/shadow -F perm=wa -k identity
-a always,exit -F path=/etc/gshadow -F perm=wa -k identity
-a always,exit -F path=/etc/sudoers -F perm=wa -k privilege
-a always,exit -F dir=/etc/sudoers.d -F perm=wa -k privilege
-a always,exit -F path=/etc/ssh/sshd_config -F perm=wa -k sshd
-a always,exit -F dir=/etc/ssh/sshd_config.d -F perm=wa -k sshd
-a always,exit -F path=/etc/crontab -F perm=wa -k cron
-a always,exit -F dir=/etc/cron.d -F perm=wa -k cron
-a always,exit -F dir=/var/spool/cron -F perm=wa -k cron
-a always,exit -F dir=/etc/systemd/system -F perm=wa -k systemd
-a always,exit -F dir=/etc/rancher -F perm=wa -k k3s-config
-a always,exit -F dir=/etc/swirl-cloud -F perm=wa -k swirl-cloud
-a always,exit -F dir=/etc/ufw -F perm=wa -k firewall
-a always,exit -F path=/etc/localtime -F perm=wa -k time-change
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules
EOF
  edit_root_file /etc/audit/auditd.conf 's/^max_log_file[[:space:]]*=.*/max_log_file = 32/; s/^num_logs[[:space:]]*=.*/num_logs = 8/'
  # Container churn writes roughly 250 MB of raw accounting a day; keep two weeks.
  edit_root_file /etc/logrotate.d/acct 's/^([[:space:]]*)rotate [0-9]+$/\1rotate 14/'
  sudo augenrules --load >/dev/null
  sudo systemctl enable --now auditd acct >/dev/null 2>&1
}

# Retire legacy rkhunter from hosts that previously installed it. Host file
# integrity and package verification are covered by AIDE, debsums and auditd.
remove_legacy_rkhunter() {
  local removed_units=false
  local unit_file
  local rkhunter_units
  local rkhunter_status
  rkhunter_units="$(systemctl list-unit-files swirl-cloud-rkhunter.timer swirl-cloud-rkhunter.service --no-legend 2>/dev/null || true)"
  if grep -q swirl-cloud-rkhunter <<< "$rkhunter_units"; then
    sudo systemctl disable --now swirl-cloud-rkhunter.timer swirl-cloud-rkhunter.service >/dev/null 2>&1 || true
  fi
  for unit_file in /etc/systemd/system/swirl-cloud-rkhunter.timer /etc/systemd/system/swirl-cloud-rkhunter.service; do
    if sudo test -e "$unit_file" || sudo test -L "$unit_file"; then
      sudo rm -f "$unit_file"
      removed_units=true
    fi
  done
  if [[ "$removed_units" == true ]]; then
    sudo systemctl daemon-reload
  fi
  sudo rm -f \
    /usr/local/sbin/swirl-cloud-rkhunter-weekly \
    /etc/rkhunter.conf.local \
    /var/lib/node_exporter/textfile_collector/swirl_cloud_rkhunter.prom
  rkhunter_status="$(dpkg-query -W -f='${Status}\n' rkhunter 2>/dev/null || true)"
  if dpkg -s rkhunter >/dev/null 2>&1 || grep -q 'config-files' <<< "$rkhunter_status"; then
    sudo env DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq rkhunter >/dev/null
  fi
  sudo rm -rf /var/lib/rkhunter /var/log/rkhunter.log /var/log/rkhunter.log.*
  record_platform_files \
    /etc/default/rkhunter \
    /etc/rkhunter.conf.local \
    /etc/systemd/system/swirl-cloud-rkhunter.service \
    /etc/systemd/system/swirl-cloud-rkhunter.timer \
    /usr/local/sbin/swirl-cloud-rkhunter-weekly
}

# Record host maintenance service results for Prometheus. Drop-ins may exist
# before their unit, and the optional collector path never blocks a unit.
configure_host_unit_metrics() {
  local unit
  write_root_file /usr/local/sbin/swirl-cloud-unit-metrics 0755 <<'EOF'
#!/bin/bash
# Managed by scripts/configure-node-security.sh
# Called from ExecStopPost; systemd provides SERVICE_RESULT for the run.
set -euo pipefail
unit="$1"
[[ "$unit" =~ ^[A-Za-z0-9@._-]+$ ]] || exit 1
metrics_dir=/var/lib/node_exporter/textfile_collector
metrics_file="$metrics_dir/swirl_cloud_unit_${unit//[^A-Za-z0-9]/_}.prom"
now="$(date +%s)"
success=0
last_success=""
[[ "${SERVICE_RESULT:-}" != success ]] || success=1
if [[ -r "$metrics_file" ]]; then
  last_success="$(awk '$1 ~ /^swirl_cloud_systemd_unit_last_success_timestamp_seconds/ {print $2}' "$metrics_file")"
fi
(( success == 0 )) || last_success="$now"
temporary="$(mktemp "$metrics_dir/.swirl_cloud_unit.XXXXXX")"
trap 'rm -f -- "$temporary"' EXIT
{
  printf '# HELP swirl_cloud_systemd_unit_last_run_timestamp_seconds Last run of a host maintenance service.\n'
  printf '# TYPE swirl_cloud_systemd_unit_last_run_timestamp_seconds gauge\n'
  printf 'swirl_cloud_systemd_unit_last_run_timestamp_seconds{unit="%s"} %s\n' "$unit" "$now"
  printf '# HELP swirl_cloud_systemd_unit_last_run_success Whether the last run succeeded.\n'
  printf '# TYPE swirl_cloud_systemd_unit_last_run_success gauge\n'
  printf 'swirl_cloud_systemd_unit_last_run_success{unit="%s"} %s\n' "$unit" "$success"
  if [[ -n "$last_success" ]]; then
    printf '# HELP swirl_cloud_systemd_unit_last_success_timestamp_seconds Last successful run.\n'
    printf '# TYPE swirl_cloud_systemd_unit_last_success_timestamp_seconds gauge\n'
    printf 'swirl_cloud_systemd_unit_last_success_timestamp_seconds{unit="%s"} %s\n' "$unit" "$last_success"
  fi
} > "$temporary"
chmod 0644 "$temporary"
mv -f "$temporary" "$metrics_file"
EOF
  # "+" runs the hook with full privileges, also for units with their own user.
  for unit in swirl-cloud-k3s-backup.service swirl-cloud-k3s-backup-verify.service \
    swirl-cloud-postgres-dump.service swirl-cloud-vault-unseal.service \
    swirl-cloud-etcd-defrag.service swirl-cloud-game-day.service \
    swirl-cloud-registry-probe.service swirl-cloud-first-steps.service \
    dailyaidecheck.service; do
    write_root_file "/etc/systemd/system/$unit.d/50-swirl-cloud-metrics.conf" <<'EOF'
# Managed by scripts/configure-node-security.sh
[Service]
ReadWritePaths=-/var/lib/node_exporter/textfile_collector
ExecStopPost=-+/usr/local/sbin/swirl-cloud-unit-metrics %n
EOF
  done
  sudo systemctl daemon-reload
}

# The control calendar's duties for the compliance dashboard: when each was last
# done and its period, read hourly from the ConfigMap infra/swirl-cloud-duties on a
# control plane. A manual control counts as attested while its duties are current
# (k8s/files/compliance-controls.yaml). Workers have no kubeconfig and write nothing.
configure_duty_metrics() {
  write_root_file /usr/local/sbin/swirl-cloud-duty-metrics 0755 <<'EOF'
#!/usr/bin/python3
# Managed by scripts/configure-node-security.sh
import datetime
import json
import os
import re
import subprocess
import tempfile

KUBECONFIG = "/etc/rancher/k3s/k3s.yaml"
METRICS = "/var/lib/node_exporter/textfile_collector"
if not os.path.exists(KUBECONFIG):
    raise SystemExit(0)
read = subprocess.run(["kubectl", "--kubeconfig", KUBECONFIG, "--request-timeout=20s", "-n", "infra", "get", "configmap",
                       "swirl-cloud-duties", "--ignore-not-found", "-o", "json"], capture_output=True, text=True, timeout=60)
if read.returncode:
    raise SystemExit(0)
data = json.loads(read.stdout).get("data", {}) if read.stdout.strip() else {}
catalog, completions = json.loads(data.get("catalog") or "[]"), json.loads(data.get("completions") or "{}")
rows = ["# HELP swirl_cloud_duty_last_done_timestamp_seconds When a control-calendar duty was last recorded done, or 0.",
        "# TYPE swirl_cloud_duty_last_done_timestamp_seconds gauge",
        "# HELP swirl_cloud_duty_period_seconds How often a control-calendar duty is due.",
        "# TYPE swirl_cloud_duty_period_seconds gauge"]
for duty in catalog:
    if not re.fullmatch(r"[a-z0-9-]+", str(duty.get("id", ""))) or not isinstance(duty.get("every_days"), int):
        continue
    done = completions.get(duty["id"], {}).get("done")
    when = 0
    if done:
        when = int(datetime.datetime.strptime(done, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp())
    rows += [f'swirl_cloud_duty_last_done_timestamp_seconds{{duty="{duty["id"]}"}} {when}',
             f'swirl_cloud_duty_period_seconds{{duty="{duty["id"]}"}} {duty["every_days"] * 86400}']
descriptor, temporary = tempfile.mkstemp(prefix=".swirl_cloud_duties.", dir=METRICS)
try:
    with os.fdopen(descriptor, "w") as handle:
        handle.write("\n".join(rows) + "\n")
    os.chmod(temporary, 0o644)
    os.replace(temporary, os.path.join(METRICS, "swirl_cloud_duties.prom"))
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
EOF
  write_root_file /etc/systemd/system/swirl-cloud-duty-metrics.service <<'EOF'
[Unit]
Description=Export the Swirl Cloud control-calendar duties for node-exporter

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/swirl-cloud-duty-metrics
EOF
  write_root_file /etc/systemd/system/swirl-cloud-duty-metrics.timer <<'EOF'
[Unit]
Description=Refresh the Swirl Cloud control-calendar duty metrics

[Timer]
OnBootSec=5min
OnUnitActiveSec=1h

[Install]
WantedBy=timers.target
EOF
  sudo systemctl daemon-reload
  sudo systemctl enable --now swirl-cloud-duty-metrics.timer >/dev/null
  sudo systemctl start swirl-cloud-duty-metrics.service
}

# Lynis FINT-4350: weekly, report-only AIDE check via the packaged dailyaidecheck
# units. High-churn paths are excluded; the exporter leaves package updates out of
# the findings. Reports go to the journal (no mailer). The first database build
# runs in the background.
configure_file_integrity() {
  if ! dpkg -s aide-common >/dev/null 2>&1; then
    apt_update
    sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends aide aide-common >/dev/null
  fi
  write_root_file /etc/aide/aide.conf.d/98_swirl-cloud <<'EOF'
# Managed by scripts/configure-node-security.sh
!/var/lib/(rancher|longhorn|kubelet|containerd|docker|cni|fluent-bit|node_exporter)(/|$)
!/var/lib/swirl-cloud/filebeat-lynis(/|$)
!/var/log/(pods|containers|audit|account|lynis-reports|journal)(/|$)
!/var/backups/swirl-cloud(/|$)
!/run/.
!/var/lib/crowdsec/data(/|$)
!/(var/)?tmp/.
# State that changes on its own every week: Longhorn's iSCSI sessions, kubectl's
# cache, package lists and caches, dpkg daily backups, systemd's timer stamps,
# device links and logs shipped elsewhere. Configuration and programs stay watched.
!/var/lib/iscsi(/|$)
!/(root/)?\.kube/cache(/|$)
!/root/\.cache(/(restic|helm)(/|$)|$)
!/var/backups/(alternatives\.tar|apt\.extended_states|dpkg\.(arch|diversions|statoverride|status))\..*
!/var/lib/apt/(lists|periodic|listchanges(-old)?)(/|$)
!/var/cache/(apt|man|apparmor|swcatalog|apt-show-versions|snapd|ldconfig|motd-news)(/|$)
!/var/cache/debconf/tmp\.ci$
!/var/lib/systemd/timers(/|$)
!/var/lib/(ubuntu-advantage|update-notifier|smartmontools|landscape|PackageKit|swcatalog|ubuntu-release-upgrader|update-manager|ucf|kubevirt-node-labeller|mdcheck)(/|$)
!/var/log/(kubernetes|sysstat|unattended-upgrades)(/|$)
!/var/log/(lynis\.log|lynis-report\.dat)$
!/var/log/crowdsec.*\.log(\..+)?$
!/var/log/(auth|apport)\.log(\.[0-9]+(\.gz)?)?$
!/etc/crowdsec/hub/\.index\.json$
!/dev/(block|bsg|char|cpu|disk|longhorn|sd[a-z]+|sg[0-9]+|vsock)(/|$)
# Home directories: only ~/.ssh and login shell files are monitored.
!/home/[^/]+/(?!\.ssh(/|$)|\.(bashrc|profile|bash_profile|bash_logout)$)
EOF
  write_root_file /usr/local/sbin/swirl-cloud-aide-report 0755 <<'EOF'
#!/bin/sh
# Managed by scripts/configure-node-security.sh
# dailyaidecheck's MAILCMD: ignore the mail arguments and log the report.
exec systemd-cat -t aide-report
EOF
  # dailyaidecheck's own package filter counts a report it has truncated and says
  # nothing changed; with it off the report lists every change and the exporter filters.
  edit_root_file /etc/default/aide 's/^COPYNEWDB=.*/COPYNEWDB=yes/; s/^FILTERUPDATES=.*/FILTERUPDATES=no/; s/^FILTERINSTALLATIONS=.*/FILTERINSTALLATIONS=no/'
  if sudo grep -q '^MAILCMD=' /etc/default/aide; then
    edit_root_file /etc/default/aide 's#^MAILCMD=.*#MAILCMD=/usr/local/sbin/swirl-cloud-aide-report#'
  else
    printf 'MAILCMD=/usr/local/sbin/swirl-cloud-aide-report\n' | sudo tee -a /etc/default/aide >/dev/null
  fi
  # The findings, not only the run: after each check, as root (the service runs as
  # _aide), the entries of /var/log/aide/aide.log become swirl_cloud_aide_entries,
  # less the files of packages dpkg installed or upgraded since the previous check
  # and the files the platform's own scripts installed and recorded, while they
  # still hold what was recorded (scripts/lib/platform-files.sh).
  # dailyaidecheck's own FILTERUPDATES counts a report it has truncated and says
  # nothing changed, so the filter is done here.
  write_root_file /usr/local/sbin/swirl-cloud-aide-metrics 0755 <<'EOF'
#!/usr/bin/python3
# Managed by scripts/configure-node-security.sh
import datetime
import hashlib
import os
import re
import stat
import subprocess
import tempfile

LOG = "/var/log/aide/aide.log"
PLATFORM_FILES = "/var/lib/swirl-cloud/platform-files.d/manifest"
DPKG_LOGS = ("/var/log/dpkg.log.1", "/var/log/dpkg.log")
METRICS = "/var/lib/node_exporter/textfile_collector"
STAMP = re.compile(r"^Start timestamp: (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)")


def read(path):
    try:
        with open(path, errors="replace") as handle:
            return handle.read().splitlines()
    except OSError:
        return []


def started(lines):
    return next((m.group(1) for m in map(STAMP.match, lines) if m), None)


lines = read(LOG)
entries, section = {"added": [], "removed": [], "changed": []}, None
for line in lines:
    heading = re.match(r"^(Added|Removed|Changed) entries:\s*$", line)
    if heading:
        section = heading.group(1).lower()
    elif line.startswith("Detailed information about changes"):
        section = None
    elif section and ": /" in line:
        entries[section].append("/" + line.split(": /", 1)[1])
clean = any("found NO differences" in line for line in lines)
until = started(lines)
if not until or not (clean or any(entries.values())):
    raise SystemExit(0)
since = started(read(LOG + ".0")) or (datetime.datetime.strptime(until, "%Y-%m-%d %H:%M:%S")
                                      - datetime.timedelta(days=8)).strftime("%Y-%m-%d %H:%M:%S")
packages, removed_packages = set(), set()
for path in DPKG_LOGS:
    for fields in map(str.split, read(path)):
        if len(fields) >= 4 and since <= f"{fields[0]} {fields[1]}" <= until:
            if fields[2] in ("install", "upgrade"):
                packages.add(fields[3])
            elif fields[2] in ("remove", "purge"):
                removed_packages.add(fields[3])
owned = set()
for package in sorted(packages):
    listing = subprocess.run(["dpkg", "-L", package], capture_output=True, text=True)
    if listing.returncode == 0:
        owned.update(path for path in listing.stdout.splitlines() if path)
names = {package.split(":")[0] for package in (packages | removed_packages)}
removed_names = {package.split(":")[0] for package in removed_packages}
owned_py_dirs = {os.path.dirname(p) for p in owned if p.endswith(".py")}
PYC = re.compile(r"^(.+)/__pycache__/([^/]+)\.cpython-\d+\.pyc$")
KERNEL_PKG = re.compile(r"^linux-(headers|modules|image|tools|main-modules-[a-z0-9-]+)-([0-9][0-9A-Za-z.+-]+)$")


def kernel_versions(pkg_set):
    versions = set()
    for pkg in pkg_set:
        m = KERNEL_PKG.match(pkg.split(":")[0])
        if m:
            versions.add((m.group(1), m.group(2)))
    return versions


installed_kernels = kernel_versions(packages)
removed_kernels = kernel_versions(removed_packages)


def matches_kernel_path(path, change):
    if change == "removed":
        for kind, ver in removed_kernels:
            if kind == "headers" and (path == f"/usr/src/linux-headers-{ver}" or path.startswith(f"/usr/src/linux-headers-{ver}/")):
                return True
            if kind in ("modules", "image") or kind.startswith("main-modules-"):
                for root in (f"/usr/lib/modules/{ver}", f"/lib/modules/{ver}"):
                    if path == root or path.startswith(root + "/"):
                        return True
                if path == f"/usr/lib/modprobe.d/blacklist_linux_{ver}.conf":
                    return True
            if kind == "image" and (path.startswith("/boot/") and path.endswith(f"-{ver}")):
                return True
            if kind == "tools" and (path == f"/usr/lib/linux-tools-{ver}" or path.startswith(f"/usr/lib/linux-tools-{ver}/")):
                return True
    else:
        for kind, ver in installed_kernels:
            if kind in ("image", "modules"):
                if path == f"/boot/initrd.img-{ver}":
                    return True
                for root in (f"/usr/lib/modules/{ver}/modules.", f"/lib/modules/{ver}/modules."):
                    if path.startswith(root):
                        return True
        if change == "changed" and (installed_kernels or removed_kernels) and path in (
            "/boot/grub",
            "/boot/grub/grub.cfg",
            "/boot/initrd.img",
            "/boot/initrd.img.old",
            "/boot/vmlinuz",
            "/boot/vmlinuz.old",
        ):
            return True
    return False


def matches_removed_package_tree(path, change):
    if change != "removed" or not removed_names:
        return False
    for prefix in ("/var/lib/", "/usr/share/doc/", "/usr/share/"):
        if path.startswith(prefix):
            rest = path[len(prefix):]
            pkg = rest.split("/", 1)[0]
            if pkg in removed_names:
                return True
    return False


def from_packages(path, change):
    """A file of a package dpkg changed in the window, or dpkg's record of that change."""
    if path in owned:
        return True
    if path.endswith("/__pycache__") and os.path.dirname(path) in owned_py_dirs:
        return True
    pyc = PYC.match(path)
    if pyc and f"{pyc.group(1)}/{pyc.group(2)}.py" in owned:
        return True
    if matches_kernel_path(path, change):
        return True
    if matches_removed_package_tree(path, change):
        return True
    if packages and path.startswith("/etc/alternatives/") and os.path.islink(path):
        try:
            if os.path.realpath(path) in owned:
                return True
        except OSError:
            pass
    if path.startswith("/var/lib/dpkg/info/"):
        return path.rsplit("/", 1)[1].rsplit(".", 1)[0].split(":", 1)[0] in names
    return bool(packages or removed_packages) and (
        path in (
            "/var/lib/dpkg/status",
            "/var/lib/dpkg/status-old",
            "/var/lib/dpkg/available",
            "/var/lib/dpkg/arch-native",
            "/var/lib/dpkg/triggers",
            "/var/lib/systemd/deb-systemd-helper-enabled",
            "/etc/ld.so.cache",
            "/usr/share/info/dir",
            "/usr/share/info/dir.old",
            "/usr/share/icons/hicolor/icon-theme.cache",
        )
        or path.startswith("/var/lib/dpkg/triggers/")
        or path.startswith("/var/lib/dpkg/alternatives/")
        or path.startswith("/var/lib/systemd/deb-systemd-helper-enabled/"))


recorded = {fields[4]: fields[:4] for fields in (line.split("\t", 4) for line in read(PLATFORM_FILES)) if len(fields) == 5}


def mode_and_owner(info):
    return "%o:%d:%d" % (stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid)


def digest(path):
    sha = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            sha.update(block)
    return sha.hexdigest()


def from_platform(path):
    """A path the platform's scripts installed that still holds exactly what they
    recorded (content, mode and owner; a link's target), or one they deleted."""
    kind, value, owner = recorded.get(path, ("", "", ""))[:3]
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return kind == "removed"
    except OSError:
        return False
    if kind == "link":
        return stat.S_ISLNK(info.st_mode) and os.readlink(path) == value
    if kind == "dir":
        return stat.S_ISDIR(info.st_mode) and mode_and_owner(info) == owner
    try:
        return kind == "file" and stat.S_ISREG(info.st_mode) and mode_and_owner(info) == owner and digest(path) == value
    except OSError:
        return False


def is_manifest_metadata(path):
    """The platform-files manifest itself (and its private directory) changes whenever
    a platform script records an install; accept it only alongside other valid platform
    entries and only while its permissions remain private (no group/other bits)."""
    manifest_dir = os.path.dirname(PLATFORM_FILES)
    if path not in (PLATFORM_FILES, manifest_dir):
        return False
    try:
        info = os.lstat(path)
    except OSError:
        return False
    if path == PLATFORM_FILES:
        return stat.S_ISREG(info.st_mode) and (stat.S_IMODE(info.st_mode) & 0o077) == 0
    return stat.S_ISDIR(info.st_mode) and (stat.S_IMODE(info.st_mode) & 0o077) == 0


kinds = {change: [("package" if from_packages(p, change) else "platform" if from_platform(p) else "finding") for p in paths]
         for change, paths in entries.items()}
if any("platform" in found for found in kinds.values()):
    for change, paths in entries.items():
        for idx, p in enumerate(paths):
            if kinds[change][idx] == "finding" and is_manifest_metadata(p):
                kinds[change][idx] = "platform"
rows = ["# HELP swirl_cloud_aide_entries Files the last AIDE check found added, removed or changed, outside package updates "
        "and the platform's own recorded installs.",
        "# TYPE swirl_cloud_aide_entries gauge"]
rows += [f'swirl_cloud_aide_entries{{change="{change}"}} {found.count("finding")}' for change, found in kinds.items()]
rows += ["# HELP swirl_cloud_aide_package_entries Files of the last AIDE check that packages dpkg installed or upgraded changed.",
         "# TYPE swirl_cloud_aide_package_entries gauge"]
rows += [f'swirl_cloud_aide_package_entries{{change="{change}"}} {found.count("package")}' for change, found in kinds.items()]
rows += ["# HELP swirl_cloud_aide_platform_entries Files of the last AIDE check that the platform's scripts installed, "
         "unchanged since (/var/lib/swirl-cloud/platform-files.d/manifest).",
         "# TYPE swirl_cloud_aide_platform_entries gauge"]
rows += [f'swirl_cloud_aide_platform_entries{{change="{change}"}} {found.count("platform")}' for change, found in kinds.items()]
rows += ["# HELP swirl_cloud_aide_report_timestamp_seconds When the last AIDE check started.",
         "# TYPE swirl_cloud_aide_report_timestamp_seconds gauge",
         "swirl_cloud_aide_report_timestamp_seconds %d" % datetime.datetime.strptime(until + " +0000", "%Y-%m-%d %H:%M:%S %z").timestamp()]
descriptor, temporary = tempfile.mkstemp(prefix=".swirl_cloud_aide.", dir=METRICS)
try:
    with os.fdopen(descriptor, "w") as handle:
        handle.write("\n".join(rows) + "\n")
    os.chmod(temporary, 0o644)
    os.replace(temporary, os.path.join(METRICS, "swirl_cloud_aide.prom"))
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
EOF
  write_root_file /etc/systemd/system/dailyaidecheck.service.d/51-swirl-cloud-aide-findings.conf <<'EOF'
# Managed by scripts/configure-node-security.sh
[Service]
ExecStopPost=-+/usr/local/sbin/swirl-cloud-aide-metrics
EOF
  write_root_file /etc/systemd/system/dailyaidecheck.timer.d/50-swirl-cloud-weekly.conf <<'EOF'
# Managed by scripts/configure-node-security.sh
[Timer]
OnCalendar=
OnCalendar=Sun *-*-* 02:50:00
RandomizedDelaySec=1h
EOF
  sudo aide --config=/etc/aide/aide.conf --config-check >/dev/null || err "AIDE rejected its managed configuration"
  sudo systemctl daemon-reload
  sudo systemctl enable --now dailyaidecheck.timer >/dev/null
  if ! sudo test -s /var/lib/aide/aide.db && ! systemctl is-active --quiet swirl-cloud-aide-init.service; then
    info "Building the initial AIDE database in the background (swirl-cloud-aide-init.service)."
    sudo systemd-run --quiet --unit=swirl-cloud-aide-init --property=Nice=10 \
      --property=IOSchedulingClass=idle /usr/sbin/aideinit --yes --force
  fi
}

# Controls that never touch the firewall or Kubernetes networking, so they are
# safe on a live host. SSH changes are limited to validated session options.
configure_host_baseline() {
  configure_login_banner
  configure_metrics_textfile_directory
  configure_reboot_required_metrics
  configure_host_unit_metrics
  configure_duty_metrics
  configure_hardware_health
  configure_package_audit_tools
  purge_residual_kernel_packages
  configure_password_quality
  configure_kernel_hardening
  configure_host_audit
  remove_legacy_rkhunter
  configure_file_integrity
  configure_unused_protocol_modules
  configure_restricted_file_modes
  configure_lynis_accepted_findings
  configure_ssh_session_limits
  info "Host baseline applied."
}

disable_unused_rpcbind() {
  # NFSv4 does not need rpcbind; keep it only while an NFS mount is active.
  if findmnt -rn -t nfs,nfs4 >/dev/null 2>&1; then
    warn "An NFS mount is active; leaving rpcbind unchanged."
    return 0
  fi

  local rpcbind_units
  rpcbind_units="$(systemctl list-unit-files rpcbind.service rpcbind.socket --no-legend 2>/dev/null || true)"
  if grep -q rpcbind <<< "$rpcbind_units"; then
    sudo systemctl disable --now rpcbind.socket rpcbind.service >/dev/null 2>&1 || true
  fi
}

configure_log_retention() {
  local cloud_init_config="/etc/logrotate.d/cloud-init"
  local duplicate_config="/etc/logrotate.d/cloud-init-base"
  local legacy_backup

  write_root_file /etc/systemd/journald.conf.d/99-swirl-cloud-retention.conf <<'EOF'
# Managed by scripts/configure-node-security.sh
Storage=persistent
SystemMaxUse=4G
MaxRetentionSec=3month
Compress=yes
Seal=yes
EOF

  backup_file_if_exists /etc/logrotate.d/rsyslog
  write_root_file /etc/logrotate.d/rsyslog <<'EOF'
# Managed by scripts/configure-node-security.sh
# Keep authentication evidence for approximately three months while retaining
# the higher-volume general system logs for four weeks.
/var/log/auth.log
{
    rotate 13
    weekly
    missingok
    notifempty
    compress
    delaycompress
    sharedscripts
    postrotate
        /usr/lib/rsyslog/rsyslog-rotate
    endscript
}

/var/log/syslog
/var/log/mail.log
/var/log/kern.log
/var/log/user.log
/var/log/cron.log
{
    rotate 4
    weekly
    missingok
    notifempty
    compress
    delaycompress
    sharedscripts
    postrotate
        /usr/lib/rsyslog/rsyslog-rotate
    endscript
}
EOF

  # Some Ubuntu releases define the cloud-init log twice, which fails every
  # logrotate run. Move the duplicate out of logrotate.d.
  if sudo test -f "$cloud_init_config" && sudo test -f "$duplicate_config" && \
     sudo cmp -s "$cloud_init_config" "$duplicate_config"; then
    sudo install -d -o root -g root -m 0700 /var/backups/swirl-cloud/config/etc/logrotate.d
    sudo mv "$duplicate_config" /var/backups/swirl-cloud/config/etc/logrotate.d/cloud-init-base.disabled-swirl-cloud
  fi

  # logrotate reads *.bak-* files in logrotate.d as policies; move them out
  # before validating.
  while IFS= read -r legacy_backup; do
    sudo install -d -o root -g root -m 0700 /var/backups/swirl-cloud/config/etc/logrotate.d
    sudo mv "$legacy_backup" "/var/backups/swirl-cloud/config/etc/logrotate.d/$(basename "$legacy_backup")"
  done < <(sudo find /etc/logrotate.d -maxdepth 1 -type f -name '*.bak-*' -print)

  local logrotate_debug
  logrotate_debug="$(sudo logrotate --debug /etc/logrotate.conf 2>&1 || true)"
  if grep -q '^error:' <<< "$logrotate_debug"; then
    err "The generated logrotate configuration failed validation"
  fi
  sudo systemctl restart systemd-journald
  sudo systemctl reset-failed logrotate.service
  sudo systemctl start logrotate.service
}
