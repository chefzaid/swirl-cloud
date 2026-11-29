#!/usr/bin/env bash
# Guard the local modes of scripts/configure-ha-control-planes.sh on a fake root:
# --prepare-local does nothing outside HA, writes the K3s drop-in that turns off
# timeout-based force detach, and refuses layouts that would silently override
# it (CLI controller arguments, a conflicting policy, a later drop-in replacing
# controller arguments); --verify-local passes only when the running controller
# was started with the flag; --restart-pending-local tells a changed drop-in
# from one the running K3s already read.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin" FAKE="$STATE/root"
mkdir -p "$BIN" "$STATE/tmp"
cat > "$BIN/sudo" <<'STUB'
#!/usr/bin/env bash
command="$1"; shift; args=(); skip=0
for arg in "$@"; do
  if ((skip)); then skip=0; continue; fi
  [[ "$command" == install && ( "$arg" == -o || "$arg" == -g ) ]] && { skip=1; continue; }
  if [[ "$arg" == /* && "$arg" != "$TMPDIR"/* ]]; then args+=("$FAKE$arg"); else args+=("$arg"); fi
done
[[ "$command" == journalctl ]] && { cat "$JOURNAL"; exit 0; }
exec "$command" "${args[@]}"
STUB
cat > "$BIN/systemctl" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  "is-active --quiet k3s") exit 0 ;;
  *InvocationID*) echo 0123456789abcdef0123456789abcdef ;;
  *ExecMainStartTimestamp*) echo "${STARTED:-Sun 2026-11-29 10:00:00 UTC}" ;;
esac
STUB
chmod +x "$BIN"/*
DROPIN="$FAKE/etc/rancher/k3s/config.yaml.d/99-swirl-cloud-ha-storage-safety.yaml"
run() { env PATH="$BIN:$PATH" FAKE="$FAKE" TMPDIR="$STATE/tmp" JOURNAL="$STATE/journal" "${@:2}" \
    bash "$ROOT/scripts/configure-ha-control-planes.sh" "$1"; }
fresh() { rm -rf "$FAKE"; mkdir -p "$FAKE/etc/rancher/k3s/config.yaml.d" "$FAKE/etc/systemd/system" "$FAKE/etc/default"; }

fresh
run --prepare-local HIGH_AVAILABILITY_ENABLED=false || fail 'Outside HA prepare fails'
[[ ! -e "$DROPIN" ]] || fail 'A drop-in was written outside HA'
run --prepare-local HIGH_AVAILABILITY_ENABLED=true || fail 'HA prepare fails'
grep -Fqx '  - disable-force-detach-on-timeout=true' "$DROPIN" || fail 'The drop-in does not turn off force detach'
before="$(stat -c %Y "$DROPIN")"; sleep 1
run --prepare-local HIGH_AVAILABILITY_ENABLED=true
[[ "$(stat -c %Y "$DROPIN")" == "$before" ]] || fail 'An unchanged drop-in is rewritten'

fresh; echo 'ExecStart=/usr/local/bin/k3s server --kube-controller-manager-arg=foo' > "$FAKE/etc/systemd/system/k3s.service"
if run --prepare-local HIGH_AVAILABILITY_ENABLED=true 2>/dev/null; then fail 'CLI controller arguments are accepted'; fi
[[ ! -e "$DROPIN" ]] || fail 'A drop-in was written beside CLI controller arguments'
fresh; echo 'disable-controller-manager: true' > "$FAKE/etc/rancher/k3s/config.yaml"
if run --prepare-local HIGH_AVAILABILITY_ENABLED=true 2>/dev/null; then fail 'A disabled controller manager is accepted'; fi
fresh; printf 'kube-controller-manager-arg:\n  - node-monitor-grace-period=20s\n' > "$FAKE/etc/rancher/k3s/config.yaml.d/zz-late.yaml"
if run --prepare-local HIGH_AVAILABILITY_ENABLED=true 2>/dev/null; then fail 'A later drop-in replacing controller arguments is accepted'; fi
fresh; printf 'kube-controller-manager-arg:\n  - node-monitor-grace-period=20s\n' > "$FAKE/etc/rancher/k3s/config.yaml.d/10-early.yaml"
run --prepare-local HIGH_AVAILABILITY_ENABLED=true || fail 'An earlier drop-in blocks the managed one'

echo 'I1129 Running kube-controller-manager --disable-force-detach-on-timeout=true --leader-elect=true' > "$STATE/journal"
run --verify-local || fail 'A controller started with the flag does not verify'
echo 'I1129 Running kube-controller-manager --leader-elect=true' > "$STATE/journal"
if run --verify-local; then fail 'A controller started without the flag verifies'; fi
echo 'I1129 Running kube-controller-manager --disable-force-detach-on-timeout=true --disable-force-detach-on-timeout=false' > "$STATE/journal"
if run --verify-local; then fail 'A flag overridden to false verifies'; fi
rm -f "$DROPIN"
echo 'I1129 Running kube-controller-manager --disable-force-detach-on-timeout=true' > "$STATE/journal"
if run --verify-local; then fail 'Verification passes without the drop-in'; fi

run --prepare-local HIGH_AVAILABILITY_ENABLED=true
run --restart-pending-local STARTED="Sat 2026-11-28 10:00:00 UTC" || fail 'A drop-in newer than K3s is not pending'
if run --restart-pending-local STARTED="$(date -u -d '+1 hour' '+%a %Y-%m-%d %H:%M:%S UTC')"; then fail 'A drop-in K3s already read is pending'; fi

printf '[PASS] HA storage safety drop-in\n'
