#!/usr/bin/env bash
# k8s/files/clamav/signatures.sh, run with its paths moved under a temporary
# root and stub sigtool and freshclam: an empty volume takes the image's set
# rather than downloading it; a volume older than the image takes the image's
# database (dropping an older .cld); a newer volume is kept; freshclam failing
# keeps the set on the volume; a set still incomplete stops clamd from
# starting; a killed download's temporary directory is removed.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/bundled"
sed -e "s#/var/lib/clamav#$T/bundled#" -e "s#^db=/signatures#db=$T/volume#" -e "s#/etc/clamav-config/#$T/#" \
  "$ROOT/k8s/files/clamav/signatures.sh" > "$T/signatures.sh"
grep -q '/var/lib/clamav\|^db=/signatures' "$T/signatures.sh" && fail 'A path was not moved under the test root'
# A database file holds its version as "version N".
printf '#!/bin/sh\n[ "$1" = --info ] && sed -n "s/^version /Version: /p" "$2"\n' > "$T/bin/sigtool"
cat > "$T/bin/freshclam" <<'STUB'
#!/bin/sh
echo "freshclam $*" >> "$CALLS"
[ -z "${FRESHCLAM_FAILS:-}" ] || exit 52
[ -z "${FRESHCLAM_UPDATES:-}" ] || echo "version $FRESHCLAM_UPDATES" > "$VOLUME/daily.cld"
STUB
chmod +x "$T/bin"/*
db() { echo "version $2" > "$1"; }
version() { sed -n 's/^version //p' "$1"; }
for name in main daily bytecode; do db "$T/bundled/$name.cvd" 100; done
echo sign > "$T/bundled/daily-100.cvd.sign"

run() {
  : > "$T/calls"
  env PATH="$T/bin:$PATH" CALLS="$T/calls" VOLUME="$T/volume" "$@" sh "$T/signatures.sh" > "$T/out" 2>&1
}

# A new volume takes the image's set; freshclam then fetches differences only.
mkdir -p "$T/volume/tmp.12345"
run || fail "A new volume is refused: $(cat "$T/out")"
for name in main daily bytecode; do [[ "$(version "$T/volume/$name.cvd")" == 100 ]] || fail "$name was not taken from the image"; done
[[ -f "$T/volume/daily-100.cvd.sign" ]] || fail 'The signature file was not copied'
[[ ! -e "$T/volume/tmp.12345" ]] || fail 'A killed download was left behind'
grep -q "^freshclam --foreground --stdout --config-file=$T/freshclam.conf --datadir=$T/volume" "$T/calls" || fail 'freshclam did not update the volume'

# A newer volume (an update since the image) is kept as it is.
run FRESHCLAM_UPDATES=130 || fail "An update fails: $(cat "$T/out")"
db "$T/bundled/main.cvd" 120
run || fail "A rerun fails: $(cat "$T/out")"
[[ "$(version "$T/volume/daily.cld")" == 130 ]] || fail 'A newer volume database was replaced'
grep -q 'Taking daily' "$T/out" && fail 'A newer daily database was replaced by the image'

# An older volume takes the image's newer database, and its .cld goes.
db "$T/volume/main.cld" 110
run || fail "An older volume fails: $(cat "$T/out")"
[[ "$(version "$T/volume/main.cvd")" == 120 && ! -e "$T/volume/main.cld" ]] || fail 'An older database was not replaced by the image'
grep -q 'Taking main version 120 from the image (the volume had 110)' "$T/out" || fail "No message for the replacement: $(cat "$T/out")"

# freshclam failing keeps what the volume has.
run FRESHCLAM_FAILS=1 || fail "A failed freshclam stops clamd: $(cat "$T/out")"
grep -q 'keeping the signatures on the volume' "$T/out" || fail 'No message for the failed update'

# No complete set: clamd does not start.
rm "$T/volume/bytecode.cvd" "$T/bundled/bytecode.cvd"
if run FRESHCLAM_FAILS=1; then fail 'An incomplete signature set starts clamd'; fi
grep -q 'No complete signature set (missing: bytecode)' "$T/out" || fail "No message for the missing set: $(cat "$T/out")"

printf '[PASS] ClamAV signatures before clamd starts\n'
