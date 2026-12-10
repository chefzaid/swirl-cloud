#!/usr/bin/env bash
# Guards for scripts/rotate-k3s-token.sh, with stub sudo, k3s, systemctl and
# kubectl: nothing changes without --yes; a cluster with joined nodes or a
# server whose configuration passes a token is refused; the backup runs before
# the rotation and a failed backup stops it; K3s restarts once the token file
# changed, and a node that does not come back is reported, not recorded.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin"; mkdir -p "$BIN"

printf '#!/usr/bin/env bash\nexec "$@"\n' > "$BIN/sudo"
cat > "$BIN/k3s" <<'STUB'
#!/usr/bin/env bash
echo "k3s $*" >> "$CALLS"
[[ "$*" != "token rotate" || "$ROTATE" == noop ]] || echo "K10new::server:$RANDOM$RANDOM" > "$FIXTURE/data/server/token"
STUB
cat > "$BIN/systemctl" <<'STUB'
#!/usr/bin/env bash
echo "systemctl $*" >> "$CALLS"
case "$1" in
  cat) [[ "$BACKUP_UNIT" == present ]] ;;
  start) [[ "$BACKUP_RESULT" == ok ]] ;;
esac
STUB
cat > "$BIN/kubectl" <<'STUB'
#!/usr/bin/env bash
node() { printf '{"metadata":{"name":"%s","labels":{%s}},"status":{"conditions":[{"type":"Ready","status":"%s"}]}}' "$1" "$2" "$3"; }
plane='"node-role.kubernetes.io/control-plane":"true"'
ready=True; [[ "$NODE_RETURNS" == yes ]] || ! grep -q restart "$CALLS" 2>/dev/null || ready=False
case "$*" in
  *"get configmap"*) exit 0 ;;
  *" apply "*) cat > "$FIXTURE/duty.json" ;;
  *"get node cp1"*) node cp1 "$plane" "$ready" ;;
  *"get nodes"*)
    if [[ "$NODES" == 2 ]]; then printf '{"items":[%s,%s]}' "$(node cp1 "$plane" True)" "$(node w1 '' True)"
    else printf '{"items":[%s]}' "$(node cp1 "$plane" True)"; fi ;;
esac
STUB
# The duty's journal copy (scripts/lib/duties.py) goes to a file, not the host journal.
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >> "$FIXTURE/journal"\n' > "$BIN/logger"
chmod +x "$BIN"/*

run() {
  rm -rf "$STATE/fixture" "$STATE/calls"
  mkdir -p "$STATE/fixture/data/server" "$STATE/fixture/etc/config.yaml.d" "$STATE/fixture/units"
  echo "K10old::server:secret" > "$STATE/fixture/data/server/token"
  printf '[Service]\nExecStart=/usr/local/bin/k3s \\\n    server \\\n\t'"'"'--disable'"'"' \\\n\t'"'"'traefik'"'"' \\\n' > "$STATE/fixture/units/k3s.service"
  printf '%s' "${UNIT_ENV:-}" > "$STATE/fixture/units/k3s.service.env"
  [[ -z "${DROP_IN:-}" ]] || printf '%s\n' "$DROP_IN" > "$STATE/fixture/etc/config.yaml.d/50-custom.yaml"
  env PATH="$BIN:$PATH" CALLS="$STATE/calls" FIXTURE="$STATE/fixture" SWIRL_STATE_DIR="$STATE/fixture/state" \
    K3S_DATA_DIR="$STATE/fixture/data" K3S_CONFIG_ROOT="$STATE/fixture/etc" K3S_UNIT_DIR="$STATE/fixture/units" \
    SWIRL_POLL_SECONDS=0 SWIRL_READY_ATTEMPTS=3 NODES="${NODES:-1}" NODE_RETURNS="${NODE_RETURNS:-yes}" ROTATE="${ROTATE:-new}" \
    BACKUP_UNIT="${BACKUP_UNIT:-present}" BACKUP_RESULT="${BACKUP_RESULT:-ok}" \
    bash "$ROOT/scripts/rotate-k3s-token.sh" "$@" > "$STATE/out" 2>&1
}
calls() { cat "$STATE/calls" 2>/dev/null || true; }
rotated() { calls | grep -q '^k3s token rotate$'; }
refused() {  # refused SAYS SETTING=VALUE...
  local says="$1"; shift
  if env "$@" bash -c "$(declare -f run calls); $(declare -p ROOT BIN STATE); run --yes"; then fail "$* is accepted"; fi
  grep -q "$says" "$STATE/out" || fail "$*: unexpected message: $(cat "$STATE/out")"
  ! rotated || fail "$*: rotated anyway"
}

run || fail "The plan fails: $(cat "$STATE/out")"
grep -q 'Nothing changed' "$STATE/out" || fail 'No plan without --yes'
! rotated || fail 'Rotated without --yes'

refused 'not supported yet' NODES=2
refused 'passes a K3s token' UNIT_ENV=$'K3S_TOKEN=K10old::server:secret\n'
refused 'passes a K3s token' UNIT_ENV=$'K3S_TOKEN_FILE=/etc/k3s-token\n'
refused 'sets a K3s token' DROP_IN='token: K10old::server:secret'
refused 'sets a K3s token' DROP_IN='  agent-token-file: /etc/agent-token'

run --yes || fail "A rotation fails: $(cat "$STATE/out")"
order="$(calls | grep -E '^(systemctl start swirl-cloud-k3s-backup.service|k3s token rotate|systemctl restart k3s)$')"
[[ "$order" == $'systemctl start swirl-cloud-k3s-backup.service\nk3s token rotate\nsystemctl restart k3s' ]] || fail "Steps out of order: $order"
grep -q '^K10new::server:' "$STATE/fixture/data/server/token" || fail 'The token was not replaced'
[[ -s "$STATE/fixture/state/key-rotations/k3s-server-token" ]] || fail 'The rotation date is not recorded'
jq -e '.data.completions | fromjson | .["cluster-key-rotation"].note == "K3s server token rotated"' "$STATE/fixture/duty.json" >/dev/null || \
  fail 'The rotation is not recorded in the control calendar'
grep -q 'export-recovery-kit.sh' "$STATE/out" || fail 'No reminder to export a new recovery kit'

if BACKUP_RESULT=failed run --yes; then fail 'A failed backup is accepted'; fi
! rotated || fail 'Rotated after a failed backup'
if BACKUP_UNIT=missing run --yes; then fail 'A missing backup unit is accepted'; fi
BACKUP_UNIT=missing run --yes --skip-backup || fail "--skip-backup fails: $(cat "$STATE/out")"

if ROTATE=noop run --yes; then fail 'An unchanged token is accepted'; fi
calls | grep -q restart && fail 'K3s restarted although the token did not change'

if NODE_RETURNS=no run --yes; then fail 'A node that does not come back is reported as rotated'; fi
grep -q 'not Ready after the restart' "$STATE/out" || fail "No message for a node that does not come back: $(cat "$STATE/out")"
[[ ! -e "$STATE/fixture/state/key-rotations/k3s-server-token" ]] || fail 'A failed rotation is recorded'

if run --other; then fail 'An unknown option is accepted'; fi
printf '[PASS] K3s server token rotation\n'
