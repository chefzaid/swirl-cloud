#!/usr/bin/env bash
# install-application-cluster.sh checks everything it can before its first
# change to the host (the identity file, the firewall service, K3s): a
# registries.yaml that maps the platform registry elsewhere or has no mirrors
# mapping, a symlink or foreign kubeconfig destination and a malformed
# KUBELET_MAX_PODS are refused first. A stub sudo answers reads, records each
# command and stops the script at the first write, so nothing here touches
# this machine; a valid host reaches that first write.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin"; mkdir -p "$BIN" "$STATE/home"
cat > "$BIN/sudo" <<'STUB'
#!/usr/bin/env bash
echo "sudo $*" >> "$CALLS"
case "$*" in
  "-n true") exit 0 ;;
  "test -f /etc/rancher/k3s/registries.yaml") [[ -f "$STATE/registries.yaml" ]] ;;
  "cat /etc/rancher/k3s/registries.yaml") cat "$STATE/registries.yaml" ;;
  "test -f "*) exit 1 ;;
  *) echo "FIRST CHANGE" >> "$CALLS"; exit 97 ;;
esac
STUB
cat > "$BIN/tailscale" <<'STUB'
#!/usr/bin/env bash
printf '%s' '{"BackendState":"Running","Self":{"TailscaleIPs":["100.100.10.10"]},"Peer":{"p":{"Online":true,"TailscaleIPs":["100.100.0.10"]}}}'
STUB
printf '#!/usr/bin/env bash\necho "100.100.0.10 dev tailscale0 src 100.100.10.10 uid 0"\n' > "$BIN/ip"
printf '#!/usr/bin/env bash\nexit 1\n' > "$BIN/systemctl"
printf '#!/usr/bin/env bash\necho "curl $*" >> "$CALLS"; echo "FIRST CHANGE" >> "$CALLS"; exit 97\n' > "$BIN/curl"
for tool in kubectl helm; do printf '#!/usr/bin/env bash\nexit 0\n' > "$BIN/$tool"; done
chmod +x "$BIN"/*

run() {
  : > "$STATE/calls"
  env PATH="$BIN:$PATH" CALLS="$STATE/calls" STATE="$STATE" HOME="$STATE/home" "$@" \
    bash "$ROOT/scripts/install-application-cluster.sh" --config "$ROOT/config/deployment-environments.remote.example.yaml" \
    --environment int ${OUTPUT:+--output-kubeconfig "$OUTPUT"} > "$STATE/out" 2>&1
}
refused() {
  local message="$1"; shift
  if run "$@"; then fail "Accepted: $*"; fi
  grep -q -- "$message" "$STATE/out" || fail "Expected '$message': $(cat "$STATE/out")"
  ! grep -q 'FIRST CHANGE' "$STATE/calls" || fail "The host was changed before refusing ($message): $(cat "$STATE/calls")"
}

printf 'mirrors:\n  registry.example.com:\n    endpoint: ["http://10.0.0.5:5000"]\n' > "$STATE/registries.yaml"
refused 'Existing registry mirror differs from inventory'
printf 'configs:\n  registry.example.com:\n    tls: {insecure_skip_verify: true}\n' > "$STATE/registries.yaml"
refused 'exists without a top-level mirrors mapping'
rm "$STATE/registries.yaml"
mkdir -p "$STATE/home/.kube"
ln -s /dev/null "$STATE/home/.kube/apps-int.yaml"
refused 'Refusing a symlink kubeconfig destination'
rm "$STATE/home/.kube/apps-int.yaml"; echo "apiVersion: v1" > "$STATE/home/.kube/apps-int.yaml"
refused 'Output kubeconfig already belongs to a different cluster'
OUTPUT="$STATE/home/.kube/other.yaml" refused 'KUBELET_MAX_PODS must be a positive whole number' KUBELET_MAX_PODS=abc

# A clean host goes on to its first change.
printf 'mirrors:\n  registry.example.com:\n    endpoint: ["http://100.100.0.10:30500"]\n' > "$STATE/registries.yaml"
OUTPUT="$STATE/home/.kube/other.yaml" run || true
grep -q 'FIRST CHANGE' "$STATE/calls" || fail "A valid host did not reach its first change: $(cat "$STATE/out")"

printf '[PASS] Application cluster checks the host before changing it\n'
