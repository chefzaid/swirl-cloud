#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -r "$SCRIPT_DIR/lib/platform-files.sh" ]]; then
  # shellcheck source=lib/platform-files.sh
  source "$SCRIPT_DIR/lib/platform-files.sh"
fi

if [[ $EUID -ne 0 ]]; then
  command -v sudo >/dev/null 2>&1 || {
    echo "sudo is required to configure the Lynis schedule." >&2
    exit 1
  }
  exec sudo -- "$0" "$@"
fi

command -v lynis >/dev/null 2>&1 || {
  echo "Lynis must be installed before configuring its schedule." >&2
  exit 1
}
command -v systemctl >/dev/null 2>&1 || {
  echo "systemd is required to configure the Lynis schedule." >&2
  exit 1
}

install_managed_file() {
  local destination="$1"
  local mode="$2"
  local temporary_file

  temporary_file="$(mktemp)"
  if cat > "$temporary_file" && install -D -o root -g root -m "$mode" "$temporary_file" "$destination"; then
    rm -f -- "$temporary_file"
  else
    rm -f -- "$temporary_file"
    return 1
  fi
}

install_managed_file /usr/local/sbin/swirl-cloud-lynis-monthly 0750 <<'RUNNER'
#!/bin/bash
set -euo pipefail

umask 0077
archive_dir=/var/log/lynis-reports
canonical_report=/var/log/lynis-report.dat
canonical_log=/var/log/lynis.log
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
metrics_dir=/var/lib/node_exporter/textfile_collector
metrics_file="$metrics_dir/swirl_cloud_lynis.prom"

# node-exporter reads these metrics; Prometheus alerts on a failed run or a
# missing monthly success. The last success survives later failed runs.
write_metrics() {
  local status="$1" index="${2:-}" now previous_success="" temporary
  now="$(date +%s)"
  if [[ -r "$metrics_file" ]]; then
    previous_success="$(awk '$1 == "swirl_cloud_lynis_last_success_timestamp_seconds" {print $2}' "$metrics_file")"
  fi
  install -d -o root -g root -m 0755 "$metrics_dir"
  [[ ! -L "$metrics_file" ]] || { echo "Refusing to write Lynis metrics through symlink: $metrics_file" >&2; return 1; }
  temporary="$(mktemp "$metrics_dir/.swirl_cloud_lynis.XXXXXX")"
  if {
    printf '# HELP swirl_cloud_lynis_last_run_timestamp_seconds Last managed Lynis run.\n'
    printf '# TYPE swirl_cloud_lynis_last_run_timestamp_seconds gauge\n'
    printf 'swirl_cloud_lynis_last_run_timestamp_seconds %s\n' "$now"
    printf '# HELP swirl_cloud_lynis_last_run_exit_code Exit code of the last managed Lynis run.\n'
    printf '# TYPE swirl_cloud_lynis_last_run_exit_code gauge\n'
    printf 'swirl_cloud_lynis_last_run_exit_code %s\n' "$status"
    if [[ "$status" == 0 ]]; then
      previous_success="$now"
    fi
    if [[ -n "$previous_success" ]]; then
      printf '# HELP swirl_cloud_lynis_last_success_timestamp_seconds Last successful managed Lynis run.\n'
      printf '# TYPE swirl_cloud_lynis_last_success_timestamp_seconds gauge\n'
      printf 'swirl_cloud_lynis_last_success_timestamp_seconds %s\n' "$previous_success"
    fi
    if [[ "$index" =~ ^[0-9]+$ ]]; then
      printf '# HELP swirl_cloud_lynis_hardening_index Lynis hardening index of the last run.\n'
      printf '# TYPE swirl_cloud_lynis_hardening_index gauge\n'
      printf 'swirl_cloud_lynis_hardening_index %s\n' "$index"
    fi
  } > "$temporary" && chmod 0644 "$temporary" && mv -f "$temporary" "$metrics_file"; then
    :
  else
    rm -f -- "$temporary"
    return 1
  fi
}

install -d -o root -g root -m 0700 "$archive_dir"
working_dir="$(mktemp -d "$archive_dir/.run.XXXXXX")"
# Invoked indirectly by the EXIT trap.
# shellcheck disable=SC2329
cleanup() {
  rm -rf -- "$working_dir"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

report_file="$working_dir/lynis-report.dat"
log_file="$working_dir/lynis.log"
output_file="$working_dir/lynis-output.txt"

set +e
lynis audit system --cronjob --no-colors \
  --log-file "$log_file" \
  --report-file "$report_file" \
  > "$output_file" 2>&1
audit_status=$?
set -e

if [[ ! -s "$report_file" ]]; then
  echo "Lynis did not produce a structured report." >&2
  (( audit_status != 0 )) || audit_status=1
  write_metrics "$audit_status"
  exit "$audit_status"
fi

# Replace the canonical files only after a complete report exists. Filebeat
# follows the canonical report; timestamped copies provide host-side evidence.
install -o root -g root -m 0600 "$report_file" "$canonical_report"
install -o root -g root -m 0600 "$log_file" "$canonical_log"
install -o root -g root -m 0600 "$report_file" "$archive_dir/lynis-${timestamp}-report.dat"
install -o root -g root -m 0600 "$log_file" "$archive_dir/lynis-${timestamp}.log"
install -o root -g root -m 0600 "$output_file" "$archive_dir/lynis-${timestamp}.txt"

# Retain a rolling twelve months of local reports. Elasticsearch applies the
# same 365-day retention independently after Filebeat ingestion.
find "$archive_dir" -maxdepth 1 -type f -name 'lynis-*' -mtime +365 -delete

write_metrics "$audit_status" "$(awk -F= '$1 == "hardening_index" {print $2; exit}' "$report_file")"
exit "$audit_status"
RUNNER

install_managed_file /etc/systemd/system/swirl-cloud-lynis.service 0644 <<'SERVICE'
[Unit]
Description=Swirl Cloud monthly Lynis security audit
Documentation=man:lynis(8)
After=local-fs.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/swirl-cloud-lynis-monthly
UMask=0077
Nice=10
IOSchedulingClass=idle
PrivateTmp=true
ProtectHome=read-only
SERVICE

install_managed_file /etc/systemd/system/swirl-cloud-lynis.timer 0644 <<'TIMER'
[Unit]
Description=Run the Swirl Cloud Lynis audit monthly

[Timer]
OnCalendar=*-*-15 03:00:00
Persistent=true
AccuracySec=1min
Unit=swirl-cloud-lynis.service

[Install]
WantedBy=timers.target
TIMER

systemctl daemon-reload
# The distro's daily timer rewrites the report Filebeat follows; mask it so the
# monthly run is the only one.
if systemctl cat lynis.timer >/dev/null 2>&1; then
  systemctl mask --now lynis.timer >/dev/null
fi
systemctl enable --now swirl-cloud-lynis.timer >/dev/null
if declare -F record_platform_files >/dev/null; then
  record_platform_files /usr/local/sbin/swirl-cloud-lynis-monthly \
    /etc/systemd/system/swirl-cloud-lynis.service \
    /etc/systemd/system/swirl-cloud-lynis.timer \
    /etc/systemd/system/timers.target.wants/swirl-cloud-lynis.timer
fi
echo "Lynis timer configured for the 15th of every month at 03:00 local time."
