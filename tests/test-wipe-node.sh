#!/usr/bin/env bash
# Guard scripts/lib/wipe-node.sh on a copy of a node's filesystem: it removes
# K3s (through its own uninstaller), the platform timers and every platform
# volume, key and setting, keeps the host baseline and the erasure record's
# directory, reports each item as one JSON line, and still removes the data
# when the uninstaller fails, exiting non-zero.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT

node() {
  local fake="$STATE/$1" path
  rm -rf "$fake"
  for path in var/lib/longhorn/replicas/pvc-1 var/lib/rancher/k3s/server/db var/lib/swirl-cloud/evidence etc/swirl-cloud \
      var/backups/swirl-cloud/k3s usr/local/lib/swirl-cloud/source etc/rancher/k3s var/log/kubernetes/audit \
      etc/systemd/system usr/local/sbin usr/local/bin root/.kube root/.ssh root/swirl-cloud-erasure \
      etc/ufw etc/fail2ban etc/crowdsec var/lib/tailscale var/log/lynis-reports etc/ssh etc/aide; do
    mkdir -p "$fake/$path"
  done
  head -c 4096 /dev/zero > "$fake/var/lib/longhorn/replicas/pvc-1/volume-head.img"
  echo secret > "$fake/var/lib/swirl-cloud/vault-unseal-key"
  echo RESTIC_PASSWORD=x > "$fake/etc/swirl-cloud/backup.env"
  echo token > "$fake/etc/rancher/k3s/k3s.yaml"
  for unit in swirl-cloud-k3s-backup swirl-cloud-vault-unseal swirl-cloud-lynis; do
    : > "$fake/etc/systemd/system/$unit.timer"; : > "$fake/etc/systemd/system/$unit.service"
  done
  : > "$fake/usr/local/sbin/swirl-cloud-k3s-backup"; : > "$fake/usr/local/sbin/swirl-cloud-lynis-monthly"
  : > "$fake/root/.ssh/authorized_keys"; : > "$fake/root/swirl-cloud-erasure/erasure-x.json"
  : > "$fake/etc/ufw/ufw.conf"; : > "$fake/var/lib/tailscale/tailscaled.state"
  for uninstaller in k3s-uninstall.sh k3s-agent-uninstall.sh; do
    printf '#!/usr/bin/env bash\necho %s >> "%s/uninstalled"\nexit ${UNINSTALL_EXIT:-0}\n' "$uninstaller" "$fake" > "$fake/usr/local/bin/$uninstaller"
    chmod +x "$fake/usr/local/bin/$uninstaller"
  done
  : > "$fake/usr/local/bin/k3s"
}
item() { python3 -c 'import json, sys
for line in open(sys.argv[1]):
    r = json.loads(line)
    if r["item"] == sys.argv[2]: print(r["result"]); break' "$1" "$2"; }

# A control plane.
node cp
bash "$ROOT/scripts/lib/wipe-node.sh" --role control-plane --root "$STATE/cp" > "$STATE/cp.jsonl" || fail 'The wipe of a clean control plane fails'
python3 -c 'import json, sys; [json.loads(l) for l in open(sys.argv[1])]' "$STATE/cp.jsonl" || fail 'The output is not JSON lines'
[[ "$(cat "$STATE/cp/uninstalled")" == k3s-uninstall.sh ]] || fail 'A control plane does not run k3s-uninstall.sh'
for gone in var/lib/longhorn var/lib/rancher var/lib/swirl-cloud etc/swirl-cloud var/backups/swirl-cloud etc/rancher \
    usr/local/lib/swirl-cloud var/log/kubernetes root/.kube etc/systemd/system/swirl-cloud-k3s-backup.timer \
    etc/systemd/system/swirl-cloud-vault-unseal.service usr/local/sbin/swirl-cloud-k3s-backup usr/local/bin/k3s; do
  [[ ! -e "$STATE/cp/$gone" ]] || fail "/$gone is left behind"
done
for kept in root/.ssh/authorized_keys root/swirl-cloud-erasure/erasure-x.json etc/ufw/ufw.conf etc/fail2ban etc/crowdsec \
    var/lib/tailscale/tailscaled.state var/log/lynis-reports etc/ssh etc/aide etc/systemd/system/swirl-cloud-lynis.timer \
    usr/local/sbin/swirl-cloud-lynis-monthly; do
  [[ -e "$STATE/cp/$kept" ]] || fail "The host baseline lost /$kept"
done
[[ "$(item "$STATE/cp.jsonl" /var/lib/longhorn)" == removed ]] || fail 'Longhorn data is not reported as removed'
[[ "$(item "$STATE/cp.jsonl" /var/lib/cni)" == absent ]] || fail 'A missing path is not reported as absent'
python3 -c 'import json, sys
r = next(json.loads(l) for l in open(sys.argv[1]) if json.loads(l)["item"] == "/var/lib/longhorn")
assert r["bytes"] >= 4096, r' "$STATE/cp.jsonl" || fail 'The freed size is not recorded'

# A worker uses the agent uninstaller.
node worker
bash "$ROOT/scripts/lib/wipe-node.sh" --role worker --root "$STATE/worker" > /dev/null || fail 'The wipe of a worker fails'
[[ "$(cat "$STATE/worker/uninstalled")" == k3s-agent-uninstall.sh ]] || fail 'A worker does not run k3s-agent-uninstall.sh'

# A failing uninstaller still leaves no platform data, and the node reports the failure.
node broken
if UNINSTALL_EXIT=1 bash "$ROOT/scripts/lib/wipe-node.sh" --role control-plane --root "$STATE/broken" > "$STATE/broken.jsonl"; then
  fail 'A failed uninstaller is not reported'
fi
[[ "$(item "$STATE/broken.jsonl" /usr/local/bin/k3s-uninstall.sh)" == failed ]] || fail 'The uninstaller failure is not recorded'
[[ ! -e "$STATE/broken/var/lib/longhorn" && ! -e "$STATE/broken/var/lib/swirl-cloud" ]] || fail 'Data is kept after the uninstaller fails'

# A node already wiped reports everything absent and succeeds (reruns are safe).
bash "$ROOT/scripts/lib/wipe-node.sh" --role control-plane --root "$STATE/cp" > "$STATE/again.jsonl" || fail 'A rerun fails'
! grep -q '"result":"removed"' "$STATE/again.jsonl" || fail 'A rerun removes something new'

# Arguments are checked.
if bash "$ROOT/scripts/lib/wipe-node.sh" --root "$STATE/cp" 2>/dev/null; then fail 'A wipe without --role runs'; fi
if bash "$ROOT/scripts/lib/wipe-node.sh" --role 2>/dev/null; then fail 'A wipe with bare --role runs'; fi
if bash "$ROOT/scripts/lib/wipe-node.sh" --role worker --root 2>/dev/null; then fail 'A wipe with bare --root runs'; fi
# An empty or "/" root would wipe the host running the tests, so only the
# argument parsing runs here, never the removal.
sed -n '/^while (( \$# )); do$/,/^done$/p' "$ROOT/scripts/lib/wipe-node.sh" > "$STATE/arguments.sh"
grep -q -- '--root needs a directory other than /' "$STATE/arguments.sh" || fail 'The argument block is not found'
for bad in '' / // /// "$STATE/missing"; do
  # shellcheck disable=SC1091
  if (set -- --role worker --root "$bad"; source "$STATE/arguments.sh") 2>/dev/null; then fail "--root '$bad' is accepted"; fi
done
# shellcheck disable=SC1091
(set -- --role worker --root "$STATE/cp/"; source "$STATE/arguments.sh"; [[ "$ROOT" == "$STATE/cp" ]]) || fail 'A valid --root is refused'

printf '[PASS] Node wipe\n'
