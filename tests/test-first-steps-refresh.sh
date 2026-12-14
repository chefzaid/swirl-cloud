#!/usr/bin/env bash
# Guard the daily refresh of the portal's first steps without a host. The setup
# installs a copy of verify-platform.py that runs on its own (its libraries and
# translation tables beside it), both units, and enables the timer; a rerun
# replaces the copy without leaving a removed file or a temporary directory
# behind; --run-now starts the service and fails with it. The service runs the
# copy's --first-steps as root, and the scripts that complete a step start it.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin" LIB="$STATE/lib" UNITS="$STATE/units"
mkdir -p "$BIN" "$LIB" "$UNITS"
# systemctl records its calls; `start` fails while $STATE/fail-start exists.
cat > "$BIN/systemctl" <<STUB
#!/usr/bin/env bash
echo "systemctl \$*" >> "$STATE/systemd.log"
[[ "\$1" != start || ! -e "$STATE/fail-start" ]]
STUB
chmod +x "$BIN/systemctl"

configure() {
  env PATH="$BIN:$PATH" SWIRL_LIB_DIR="$LIB" SWIRL_UNIT_DIR="$UNITS" SWIRL_PLATFORM_FILES="$STATE/platform-files" \
    "${as_root[@]}" bash "$ROOT/scripts/configure-first-steps-refresh.sh" "$@"
}
as_root=()
if (( EUID != 0 )); then
  unshare -r true 2>/dev/null || { printf '[SKIP] First-steps refresh: needs root or user namespaces\n'; exit 0; }
  as_root=(unshare -r)
fi

configure > "$STATE/out" || fail "The setup fails: $(cat "$STATE/out")"
copy="$LIB/first-steps"
for file in scripts/verify-platform.py scripts/lib/console_i18n.py scripts/lib/keycloak_admin.py scripts/lib/longhorn_space.py scripts/lib/i18n/status.fr.tsv; do
  cmp -s "$ROOT/$file" "$copy/$file" || fail "The copy lacks $file"
done
# The copy imports and translates from where it is installed, not the checkout.
help="$(cd / && env -i PATH=/usr/bin:/bin python3 -B "$copy/scripts/verify-platform.py" --help)" || fail 'The installed copy does not start'
grep -q -- '--first-steps' <<< "$help" || fail 'The installed copy has no --first-steps'
for unit in swirl-cloud-first-steps.service swirl-cloud-first-steps.timer; do
  cmp -s "$ROOT/config/host/$unit" "$UNITS/$unit" || fail "$unit is not installed"
done
grep -qx 'systemctl enable --now swirl-cloud-first-steps.timer' "$STATE/systemd.log" || fail 'The timer is not enabled'
! grep -q '^systemctl start' "$STATE/systemd.log" || fail 'The setup ran the refresh without --run-now'
grep -qx 'ExecStart=/usr/bin/python3 /usr/local/lib/swirl-cloud/first-steps/scripts/verify-platform.py --first-steps' \
  "$UNITS/swirl-cloud-first-steps.service" || fail 'The service does not run the installed copy with --first-steps'
grep -qx 'User=root' "$UNITS/swirl-cloud-first-steps.service" || fail 'The service does not run as root'
# What the setup installed is recorded for AIDE's weekly report.
for path in "$copy/scripts/verify-platform.py" "$UNITS/swirl-cloud-first-steps.timer"; do
  awk -F '\t' -v path="$path" '$1 == "file" && $5 == path {found = 1} END {exit !found}' "$STATE/platform-files" ||
    fail "$path is not recorded"
done

# A rerun replaces the copy: a file the checkout no longer has goes, nothing is left over.
touch "$copy/scripts/lib/stale.py"
configure --run-now > "$STATE/out" || fail "The rerun fails: $(cat "$STATE/out")"
[[ ! -e "$copy/scripts/lib/stale.py" ]] || fail 'A rerun keeps a file the checkout no longer has'
leftovers="$(find "$LIB" -mindepth 1 -maxdepth 1 ! -name first-steps)"
[[ -z "$leftovers" ]] || fail "A rerun leaves $leftovers"
grep -qx 'systemctl start swirl-cloud-first-steps.service' "$STATE/systemd.log" || fail '--run-now does not start the refresh'
touch "$STATE/fail-start"
if configure --run-now > "$STATE/out" 2>&1; then fail '--run-now passes when the refresh fails'; fi
grep -q 'journalctl -u swirl-cloud-first-steps.service' "$STATE/out" || fail "A failed refresh names no journal: $(cat "$STATE/out")"
rm -f "$STATE/fail-start"
if configure --bogus > "$STATE/out" 2>&1; then fail 'An unknown option is accepted'; fi

# The scripts that complete a step start the refresh at once, without waiting for it.
for script in export-recovery-kit.sh configure-k3s-backups.sh; do
  grep -q 'sudo systemctl start --no-block swirl-cloud-first-steps.service' "$ROOT/scripts/$script" ||
    fail "$script does not refresh the first steps"
done
if command -v systemd-analyze >/dev/null 2>&1; then
  sed "s#/usr/local/lib/swirl-cloud/first-steps#$copy#" "$UNITS/swirl-cloud-first-steps.service" > "$STATE/swirl-cloud-first-steps.service"
  cp "$UNITS/swirl-cloud-first-steps.timer" "$STATE/"
  systemd-analyze verify "$STATE/swirl-cloud-first-steps.service" "$STATE/swirl-cloud-first-steps.timer" 2> "$STATE/analyze" ||
    fail "systemd-analyze rejects the units: $(cat "$STATE/analyze")"
fi
printf '[PASS] First-steps refresh: copy, units, timer, rerun, --run-now and the step scripts\n'
