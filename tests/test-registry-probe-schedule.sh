#!/usr/bin/env bash
# Offline safety tests for scripts/configure-registry-probe.sh and
# swirl-cloud-registry-probe systemd units (TODO §38).
set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { echo "FAIL: $*" >&2; exit 1; }

SVC="$REPO_ROOT/config/host/swirl-cloud-registry-probe.service"
TMR="$REPO_ROOT/config/host/swirl-cloud-registry-probe.timer"

grep -q '^NoNewPrivileges=true$' "$SVC" || fail "service missing NoNewPrivileges=true"
grep -q '^PrivateTmp=true$' "$SVC" || fail "service missing PrivateTmp=true"
grep -q '^ProtectSystem=strict$' "$SVC" || fail "service missing ProtectSystem=strict"
grep -q '^ReadWritePaths=/var/lib/node_exporter/textfile_collector$' "$SVC" || fail "service missing textfile ReadWritePaths"
grep -q '^EnvironmentFile=/etc/swirl-cloud/registry-probe.env$' "$SVC" || fail "service missing registry-probe.env"
grep -q '^OnCalendar=\*:0/10$' "$TMR" || fail "timer missing 10-minute schedule"
grep -q 'swirl-cloud-registry-probe' "$REPO_ROOT/scripts/lib/wipe-node.sh" || fail "wipe-node.sh must list swirl-cloud-registry-probe"

# Project access token must be strictly read_registry + write_registry only (never api or read_repository).
grep -q 'scopes: %w\[read_registry write_registry\]' "$REPO_ROOT/scripts/configure-registry-probe.sh" || fail "missing exact registry-only scopes"
grep -q 'access_level: Gitlab::Access::DEVELOPER' "$REPO_ROOT/scripts/configure-registry-probe.sh" || fail "must use Developer role (non-admin)"

bash -n "$REPO_ROOT/scripts/configure-registry-probe.sh"
echo "PASS: test-registry-probe-schedule.sh"
