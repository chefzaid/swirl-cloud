#!/usr/bin/env bash
# Guard scripts/configure-k3s-ha.sh on a fake root (a sudo stand-in maps
# absolute paths into it): an external datastore is refused before anything
# changes; an initialized etcd is kept as it is; a server without a SQLite
# datastore is refused; a SQLite backup that fails its integrity check stops
# the conversion before cluster-init is written; a good backup is made, then
# cluster-init written, K3s restarted and etcd's presence checked.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin" FAKE="$STATE/root"
mkdir -p "$BIN"
cat > "$BIN/sudo" <<'STUB'
#!/usr/bin/env bash
# Run the command with absolute paths moved under $FAKE, without owner flags; log it.
printf '%s\n' "$*" >> "$LOG"
command="$1"; shift
args=(); skip=0
for arg in "$@"; do
  if ((skip)); then skip=0; continue; fi
  case "$arg" in
    -o|-g) [[ "$command" == install ]] && { skip=1; continue; } ;;
  esac
  # The script's own temporary files (TMPDIR) are real paths.
  if [[ "$arg" == /* && "$arg" != "$TMPDIR"/* ]]; then args+=("$FAKE$arg"); else args+=("$arg"); fi
done
case "$command" in
  env|k3s|tar) exit 0 ;;
  systemctl) [[ "${1:-}" == restart ]] && mkdir -p "$FAKE/var/lib/rancher/k3s/server/db/etcd/member"; exit 0 ;;
  sqlite3)
    if [[ "$*" == *".backup "* ]]; then
      target="$(printf '%s' "$*" | sed -n "s/.*\.backup '\([^']*\)'.*/\1/p")"
      cp "${args[0]}" "$FAKE$target"; exit 0
    fi
    echo "${INTEGRITY:-ok}"; exit 0 ;;
  *) exec "$command" "${args[@]}" ;;
esac
STUB
cat > "$BIN/systemctl" <<'STUB'
#!/usr/bin/env bash
[[ "$1" == cat && "${K3S_INSTALLED:-no}" == yes ]] && { echo '[Service]'; exit 0; }
exit 1
STUB
printf '#!/usr/bin/env bash\nexit 0\n' > "$BIN/sqlite3"
chmod +x "$BIN"/*
CONFIG="$FAKE/etc/rancher/k3s/config.yaml.d/30-swirl-cloud-embedded-etcd.yaml"
fresh() { rm -rf "$FAKE" "$STATE/log"; mkdir -p "$FAKE/etc/rancher/k3s" "$FAKE/etc/systemd/system" "$FAKE/var/lib/rancher/k3s/server/db" \
    "$FAKE/var/backups"; }
mkdir -p "$STATE/tmp"
run() { env PATH="$BIN:$PATH" FAKE="$FAKE" LOG="$STATE/log" TMPDIR="$STATE/tmp" "$@" bash "$ROOT/scripts/configure-k3s-ha.sh"; }

fresh
if run K3S_DATASTORE_ENDPOINT=postgres://db 2>/dev/null; then fail 'An external datastore endpoint is accepted'; fi
[[ ! -e "$CONFIG" ]] || fail 'cluster-init was written for an external datastore'

fresh; mkdir -p "$FAKE/var/lib/rancher/k3s/server/db/etcd/member"
output="$(run K3S_INSTALLED=yes)" || fail 'An initialized etcd fails'
grep -q 'already initialized' <<< "$output" || fail 'An initialized etcd is not recognized'
[[ ! -e "$CONFIG" ]] || fail 'An initialized etcd was reconfigured'

fresh; printf 'datastore-endpoint: mysql://x\n' > "$FAKE/etc/rancher/k3s/config.yaml"
if run K3S_INSTALLED=yes 2>/dev/null; then fail 'A configured external datastore is converted'; fi
[[ ! -e "$CONFIG" ]] || fail 'cluster-init was written beside an external datastore'

fresh
if run K3S_INSTALLED=yes 2>/dev/null; then fail 'A server without SQLite is converted'; fi
[[ ! -e "$CONFIG" ]] || fail 'cluster-init was written without a datastore'

fresh; echo sqlite > "$FAKE/var/lib/rancher/k3s/server/db/state.db"
if run K3S_INSTALLED=yes INTEGRITY=corrupt 2>/dev/null; then fail 'A failed integrity check is ignored'; fi
[[ ! -e "$CONFIG" ]] || fail 'cluster-init was written after a failed backup'
grep -q '^systemctl restart k3s' "$STATE/log" && fail 'K3s was restarted after a failed backup'

fresh; echo sqlite > "$FAKE/var/lib/rancher/k3s/server/db/state.db"
run K3S_INSTALLED=yes > "$STATE/out" || fail 'A clean conversion fails'
grep -Fqx 'cluster-init: true' "$CONFIG" || fail 'cluster-init is not written'
[[ "$(stat -c %a "$CONFIG")" == 600 ]] || fail 'The config drop-in is readable by others'
backup="$(find "$FAKE/var/backups/swirl-cloud/k3s" -maxdepth 1 -name 'pre-etcd-*' | head -1)"
[[ -n "$backup" ]] || fail 'No pre-conversion backup directory'
grep -n '' "$STATE/log" | grep -q 'sqlite3 .*\.backup' || fail 'SQLite was not backed up'
backup_line="$(grep -n 'sqlite3 .*\.backup' "$STATE/log" | cut -d: -f1)"
restart_line="$(grep -n '^systemctl restart k3s' "$STATE/log" | cut -d: -f1)"
(( backup_line < restart_line )) || fail 'K3s was restarted before the backup'

fresh
output="$(run)" || fail 'A host without K3s fails'
grep -q 'will initialize embedded etcd when installed' <<< "$output" || fail 'A new host is not prepared'
grep -Fqx 'cluster-init: true' "$CONFIG" || fail 'A new host gets no cluster-init'

printf '[PASS] Embedded etcd preparation\n'
