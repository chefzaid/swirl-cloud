#!/usr/bin/env bash
# Offline safety tests for scripts/configure-game-day-schedule.sh and the
# swirl-cloud-game-day systemd units (TODO §38).
set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# 1. Refuses production and reserved namespaces before elevating or touching files.
for bad_ns in apps prod infra corp kube-system longhorn-system "../bad"; do
  if bash "$REPO_ROOT/scripts/configure-game-day-schedule.sh" --namespace "$bad_ns" >/dev/null 2>&1; then
    fail "configure-game-day-schedule.sh should refuse namespace $bad_ns"
  fi
done

# 2. Refuses invalid timeout values.
if bash "$REPO_ROOT/scripts/configure-game-day-schedule.sh" --namespace apps-int --timeout 0 >/dev/null 2>&1; then
  fail "configure-game-day-schedule.sh should refuse --timeout 0"
fi

# 3. Verify systemd service and timer hardening & monthly schedule.
SVC="$REPO_ROOT/config/host/swirl-cloud-game-day.service"
TMR="$REPO_ROOT/config/host/swirl-cloud-game-day.timer"
grep -q '^NoNewPrivileges=true$' "$SVC" || fail "service missing NoNewPrivileges=true"
grep -q '^PrivateTmp=true$' "$SVC" || fail "service missing PrivateTmp=true"
grep -q '^ProtectSystem=strict$' "$SVC" || fail "service missing ProtectSystem=strict"
grep -q -- '--scenario pod-loss --record' "$SVC" || fail "service must run pod-loss with --record"
grep -q '^EnvironmentFile=-/etc/swirl-cloud/game-day.env$' "$SVC" || fail "service missing game-day.env"
grep -q '^OnCalendar=\*-\*-01 03:30:00 UTC$' "$TMR" || fail "timer missing monthly schedule"
grep -q '^Persistent=true$' "$TMR" || fail "timer missing Persistent=true"

# 4. Verify wipe-node.sh removes swirl-cloud-game-day.
grep -q 'swirl-cloud-game-day' "$REPO_ROOT/scripts/lib/wipe-node.sh" || fail "wipe-node.sh must list swirl-cloud-game-day"

# 5. Syntax checks.
bash -n "$REPO_ROOT/scripts/configure-game-day-schedule.sh"

echo "PASS: test-game-day-schedule.sh (5/5)"
