#!/usr/bin/env bash
# Guard scripts/reconcile-control-plane-access.sh with stub kubectl, ip, ssh and
# scp: it reconciles workers and private control planes (never this host or a
# public-entry control plane), uses each node's recorded SSH account, refuses a
# node whose SSH session does not come from and go to the expected addresses,
# refuses a source that is not a registered control plane of this host, and
# removes its temporary directory on every node.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin"; mkdir -p "$BIN"
node() { # name ip role exposure user
  local labels='{}' annotations='{}'
  [[ "$3" == cp ]] && labels="{\"node-role.kubernetes.io/control-plane\":\"true\",\"node.swirl-cloud.io/exposure\":\"$4\"}"
  [[ "$5" != - ]] && annotations="{\"node.swirl-cloud.io/ssh-user\":\"$5\"}"
  printf '{"metadata":{"name":"%s","labels":%s,"annotations":%s},"status":{"addresses":[{"type":"InternalIP","address":"%s"}]}}' \
    "$1" "$labels" "$annotations" "$2"
}
printf '{"items":[%s,%s,%s,%s]}\n' "$(node cp-1 10.0.0.1 cp public -)" "$(node cp-2 10.0.0.2 cp local ops)" \
  "$(node cp-3 10.0.0.3 cp public -)" "$(node w-1 10.0.0.11 worker - -)" > "$STATE/nodes.json"
printf '#!/usr/bin/env bash\ncat "%s"\n' "$STATE/nodes.json" > "$BIN/kubectl"
printf '#!/usr/bin/env bash\necho "2: ens4    inet 10.0.0.1/24 scope global ens4"\n' > "$BIN/ip"
cat > "$BIN/ssh" <<'STUB'
#!/usr/bin/env bash
target="" ; command=""
while (( $# )); do case "$1" in -o|-p|-i) shift 2 ;; -n) shift ;; *) if [[ -z "$target" ]]; then target="$1"; else command="$*"; break; fi; shift ;; esac; done
echo "$target|$command" >> "$CALLS"
case "$command" in
  *SSH_CONNECTION*) address="${target#*@}"; printf '%s 50000 %s 22' "${SOURCE_SEEN:-10.0.0.1}" "${TARGET_SEEN:-$address}" ;;
  "mktemp -d /tmp/swirl-cloud-node-access.XXXXXX") echo /tmp/swirl-cloud-node-access.abc123 ;;
esac
exit 0
STUB
printf '#!/usr/bin/env bash\necho "scp $*" >> "$CALLS"\n' > "$BIN/scp"
chmod +x "$BIN"/*
run() { rm -f "$STATE/calls"; env PATH="$BIN:$PATH" CALLS="$STATE/calls" "$@" bash "$ROOT/scripts/reconcile-control-plane-access.sh" \
    --node-network-cidr 10.0.0.0/24 --control-plane-ip 10.0.0.1 --ssh-user admin > "$STATE/out" 2>&1; }
targets() { cut -d'|' -f1 "$STATE/calls" | grep -v '^scp' | sort -u | tr '\n' ' '; }

run || fail "The reconcile fails: $(cat "$STATE/out")"
[[ "$(targets)" == "admin@10.0.0.11 ops@10.0.0.2 " ]] || fail "Unexpected targets: $(targets)"
grep -q 'configure-node-security.sh --apply --reconcile-control-plane-ssh' "$STATE/calls" || fail 'The node policy is not applied'
grep -q '^ops@10.0.0.2|.*--node-role control-plane.*--private-control-plane' "$STATE/calls" || fail 'The private control plane is not marked'
grep -q '^admin@10.0.0.11|.*--node-role worker' "$STATE/calls" || fail 'The worker is not reconciled as a worker'
[[ "$(grep -c 'rm -rf -- /tmp/swirl-cloud-node-access.abc123' "$STATE/calls")" -ge 2 ]] || fail 'Temporary directories are left on nodes'

if run SOURCE_SEEN=10.0.0.9; then fail 'A session from another source is accepted'; fi
grep -q 'identity check failed' "$STATE/out" || fail 'The identity failure is not reported'
! grep -q 'configure-node-security.sh --apply' "$STATE/calls" || fail 'A node was changed after a failed identity check'
if run TARGET_SEEN=10.0.0.99; then fail 'A session to another host is accepted'; fi

rm -f "$STATE/calls"
if env PATH="$BIN:$PATH" CALLS="$STATE/calls" bash "$ROOT/scripts/reconcile-control-plane-access.sh" \
    --node-network-cidr 10.0.0.0/24 --control-plane-ip 10.0.0.11 > "$STATE/out" 2>&1; then fail 'A worker address is accepted as the source'; fi
grep -q 'not a registered control-plane' "$STATE/out" || fail 'The wrong source is not named'
if env PATH="$BIN:$PATH" CALLS="$STATE/calls" bash "$ROOT/scripts/reconcile-control-plane-access.sh" \
    --node-network-cidr 0.0.0.0/0 --control-plane-ip 10.0.0.1 > "$STATE/out" 2>&1; then fail 'A public CIDR is accepted'; fi
[[ ! -e "$STATE/calls" ]] || fail 'SSH ran after a refusal'

printf '[PASS] Control-plane SSH access reconcile\n'
