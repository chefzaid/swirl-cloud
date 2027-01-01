#!/usr/bin/env bash
# Guards for scripts/configure-tailscale-fleet.sh, answered on stdin, with stub
# ssh and scp that run the "remote" commands here and a stub node configurator:
# the API token and each node's one-use auth key travel on stdin, never in an
# argument; every server joins with its role and hostname and is tagged with
# the address it reports; the summary lists the Tailscale addresses; the remote
# copy is removed, also after a failed join; a server without passwordless sudo,
# an address that is not Tailscale's, an unsafe endpoint and a bad hostname are
# refused.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin" COPY="$STATE/scripts"
mkdir -p "$BIN" "$COPY/lib"
cp "$ROOT/scripts/configure-tailscale-fleet.sh" "$COPY/"
cp "$ROOT/scripts/lib/transport-guide.sh" "$ROOT/scripts/lib/installer-prompts.sh" "$ROOT/scripts/lib/network.sh" "$COPY/lib/"

# The node configurator, locally (verify, create a key, tag) and on a server
# (join with the key on stdin, then print the node's address last).
cat > "$COPY/configure-tailscale.sh" <<'STUB'
#!/usr/bin/env bash
input="$(cat)"
echo "configurator ${REMOTE_TARGET:-local} $* stdin=$input" >> "$CALLS"
case " $* " in
  *" --verify-account "*) [[ "$input" == tskey-api-good ]] ;;
  *" --create-auth-key "*) echo "tskey-auth-key${RANDOM}" ;;
  *" --auth-key-stdin "*)
    [[ "$REMOTE_TARGET" != "${JOIN_FAILS:-none}" ]] || exit 1
    echo "Tailscale is up"; echo; cat "$STATE/address-$REMOTE_TARGET" ;;
esac
STUB
cat > "$BIN/ssh" <<'STUB'
#!/usr/bin/env bash
while [[ "$1" == -* ]]; do [[ "$1" == -o || "$1" == -p || "$1" == -i ]] && shift; shift; done
target="$1"; shift
echo "ssh $target $*" >> "$CALLS"
[[ "$*" != *"sudo -n true"* || "${NO_SUDO:-}" != "$target" ]] || exit 1
REMOTE_TARGET="$target" exec bash -c "$*"
STUB
cat > "$BIN/scp" <<'STUB'
#!/usr/bin/env bash
while [[ "$1" == -* ]]; do [[ "$1" == -o || "$1" == -P || "$1" == -i ]] && shift; shift; done
echo "scp $*" >> "$CALLS"
exec cp "$1" "${2#*:}"
STUB
# The remote hostname and sudo check, by server.
printf '#!/usr/bin/env bash\ncase "$REMOTE_TARGET" in *10.0.0.5) echo CP-One ;; *) echo Bad_Name ;; esac\n' > "$BIN/hostname"
printf '#!/usr/bin/env bash\n[[ "$*" == "-n true" ]] && exit 0\necho "unexpected sudo $*" >&2\nexit 126\n' > "$BIN/sudo"
chmod +x "$BIN"/* "$COPY"/*.sh

remote_copies() { find /tmp -maxdepth 1 -name 'tailscale-mesh.*' | sort; }
before="$(remote_copies)"
run() {
  rm -f "$STATE/calls"
  printf '%s\n' "${answers[@]}" | env PATH="$BIN:$PATH" CALLS="$STATE/calls" STATE="$STATE" USER=tester "$@" \
    bash "$COPY/configure-tailscale-fleet.sh" > "$STATE/out" 2>&1
}
# Guide (Enter, tailnet, mesh, minutes, token), defaults (user, port, key),
# count, then per server: endpoint, user, port, key, role, hostname.
echo 100.100.1.1 > "$STATE/address-ops@10.0.0.5"
echo 100.64.0.9 > "$STATE/address-admin@db.example.com"
answers=("" example.com mesh-a 30 tskey-api-good ops "" - 2
         10.0.0.5 "" "" "" server ""
         admin@db.example.com "" 2222 "" "" db-1)
run || fail "The fleet setup fails: $(cat "$STATE/out")"
grep -q 'configurator local --role control-plane --tailnet example.com --mesh-name mesh-a --auth-key-expiry 1800 --create-auth-key --api-token-stdin stdin=tskey-api-good' "$STATE/calls" \
  || fail "The auth key was not created with the settings: $(cat "$STATE/calls")"
grep -q '^configurator ops@10.0.0.5 --role control-plane --tailnet example.com --mesh-name mesh-a --hostname cp-one --auth-key-stdin stdin=tskey-auth-key' "$STATE/calls" \
  || fail "The control plane did not join with its detected hostname: $(cat "$STATE/calls")"
grep -q '^configurator admin@db.example.com --role worker .* --hostname db-1 --auth-key-stdin stdin=tskey-auth-key' "$STATE/calls" \
  || fail 'The worker did not join with its chosen hostname'
grep -q '^ssh admin@db.example.com hostname' "$STATE/calls" || fail 'An endpoint with a user got another user'
grep -q -- '--tag-ip 100.100.1.1 --api-token-stdin stdin=tskey-api-good' "$STATE/calls" || fail 'The control plane was not tagged'
grep -q -- '--tag-ip 100.64.0.9 --api-token-stdin' "$STATE/calls" || fail 'The worker was not tagged'
grep -Eq '^admin@db.example.com +db-1 +worker +100.64.0.9$' "$STATE/out" || fail "No summary row: $(cat "$STATE/out")"
grep -Eq '^10.0.0.5 +cp-one +control-plane +100.100.1.1$' "$STATE/out" || fail "No summary row for the control plane: $(cat "$STATE/out")"
# Secrets only ever on stdin.
grep -v ' stdin=' "$STATE/calls" | grep -q 'tskey-' && fail 'A token or auth key reached an argument'
sed 's/ stdin=.*//' "$STATE/calls" | grep -q 'tskey-' && fail 'A token or auth key reached an argument'
[[ "$(remote_copies)" == "$before" ]] || fail 'A server keeps its copy of the configurator'

# A failed join removes the copy and stops before tagging.
answers=("" - mesh-a "" tskey-api-good ops "" - 1 10.0.0.5 "" "" "" worker "")
if run JOIN_FAILS=ops@10.0.0.5; then fail 'A failed join is reported as a success'; fi
grep -q 'Tailscale provisioning failed on ops@10.0.0.5' "$STATE/out" || fail "No message for the failed join: $(cat "$STATE/out")"
! grep -q -- '--tag-ip' "$STATE/calls" || fail 'A server that did not join was tagged'
[[ "$(remote_copies)" == "$before" ]] || fail 'A failed server keeps its copy of the configurator'

# An address outside Tailscale's range is refused before tagging.
echo 10.100.1.4 > "$STATE/address-ops@10.0.0.5"
if run; then fail 'A non-Tailscale address is accepted'; fi
grep -q 'did not return a valid Tailscale IPv4 address' "$STATE/out" || fail "No message for the address: $(cat "$STATE/out")"
! grep -q -- '--tag-ip' "$STATE/calls" || fail 'A non-Tailscale address was tagged'
echo 100.100.1.1 > "$STATE/address-ops@10.0.0.5"

# No root or passwordless sudo: nothing is copied there.
if run NO_SUDO=ops@10.0.0.5; then fail 'A server without passwordless sudo is accepted'; fi
grep -q 'Cannot use root or passwordless sudo on ops@10.0.0.5' "$STATE/out" || fail "No message for sudo: $(cat "$STATE/out")"
! grep -q '^scp ' "$STATE/calls" || fail 'The configurator was copied to a server that cannot run it'

# Refused before any connection: an endpoint that could carry a command, a
# hostname Tailscale cannot use, a bad role, port or token, and options.
for case in 'host:10.0.0.5;touch /tmp/x' 'role:database' 'port:70000' 'name:Bad_Name'; do
  answers=("" - mesh-a "" tskey-api-good ops "" - 1 10.0.0.5 "" "" "" worker "")
  case "$case" in
    host:*) answers[9]="${case#host:}" ;;
    role:*) answers[13]="${case#role:}" ;;
    port:*) answers[11]="${case#port:}" ;;
    name:*) answers[14]="${case#name:}" ;;
  esac
  if run; then fail "'$case' is accepted"; fi
  ! grep -q '^scp ' "$STATE/calls" 2>/dev/null || fail "'$case' still reached a server"
done
answers=("" - mesh-a "" tskey-auth-wrongkind q)
if run; then fail 'A device auth key is accepted as the API token'; fi
! grep -q '^ssh ' "$STATE/calls" 2>/dev/null || fail 'A server was contacted with the wrong kind of token'
answers=("" - mesh-a "" tskey-api-bad q)
if run; then fail 'A token Tailscale rejects is accepted'; fi
grep -q 'could not verify that token' "$STATE/out" || fail "No retry prompt for a rejected token: $(cat "$STATE/out")"
printf '' | env PATH="$BIN:$PATH" bash "$COPY/configure-tailscale-fleet.sh" --fleet > "$STATE/out" 2>&1 && fail 'An option is accepted'
grep -q 'accepts no options' "$STATE/out" || fail "No message for an option: $(cat "$STATE/out")"

printf '[PASS] Tailscale fleet setup\n'
