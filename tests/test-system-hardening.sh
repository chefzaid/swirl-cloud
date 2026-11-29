#!/usr/bin/env bash
# Guard scripts/reconcile-system-hardening.sh with a stub kubectl: a workload is
# patched (and its rollout awaited) only after the server dry run shows the
# admission hardening applied; an absent workload is skipped; a dry run that
# never shows the hardening stops the run before any patch; with the HA DNS
# policy, CoreDNS must also show three replicas spread over three nodes.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin"
mkdir -p "$BIN"
# PRESENT: workloads that exist; HARDENED: "yes" or "no"; HA_DNS: "yes" adds the policy.
cat > "$BIN/kubectl" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$CALLS"
case "$1" in
  get)
    if [[ "$2" == mutatingadmissionpolicy ]]; then [[ "${HA_DNS:-no}" == yes ]] && echo "mutatingadmissionpolicy/x"; exit 0; fi
    [[ " $PRESENT " == *" $3 "* ]] && echo "$2/$3"; exit 0 ;;
  patch)
    if [[ " $* " == *" --dry-run=server "* ]]; then
      if [[ "$HARDENED" == yes ]]; then
        security='{"seccompProfile":{"type":"RuntimeDefault"},"capabilities":{"drop":["ALL"]},"allowPrivilegeEscalation":false}'
      else
        security='{}'
      fi
      replicas=1; spread='[]'
      if [[ "${DNS_SPREAD:-no}" == yes ]]; then
        replicas=3; spread='[{"minDomains":3,"topologyKey":"kubernetes.io/hostname","whenUnsatisfiable":"DoNotSchedule"}]'
      fi
      printf '{"spec":{"replicas":%s,"template":{"spec":{"topologySpreadConstraints":%s,"containers":[{"name":"c","securityContext":%s}]}}}}\n' \
        "$replicas" "$spread" "$security"
      exit 0
    fi
    echo "PATCHED $3" >> "$CALLS"; exit 0 ;;
  rollout) exit 0 ;;
esac
STUB
printf '#!/usr/bin/env bash\nexit 0\n' > "$BIN/sleep"
chmod +x "$BIN"/*
run() { rm -f "$STATE/calls"; env PATH="$BIN:$PATH" CALLS="$STATE/calls" "$@" bash "$ROOT/scripts/reconcile-system-hardening.sh"; }
patched() { grep '^PATCHED ' "$STATE/calls" | cut -d' ' -f2 | sort | tr '\n' ' '; }

run PRESENT="metrics-server longhorn-ui" HARDENED=yes || fail 'A hardened dry run fails the reconcile'
[[ "$(patched)" == "longhorn-ui metrics-server " ]] || fail "Unexpected patches: $(patched)"
grep -q '^rollout status deployment/metrics-server' "$STATE/calls" || fail 'The rollout is not awaited'

if run PRESENT="metrics-server" HARDENED=no 2>/dev/null; then fail 'A dry run without the hardening passes'; fi
[[ -z "$(patched)" ]] || fail 'A workload was patched although admission did not harden it'
[[ "$(grep -c -- '--dry-run=server' "$STATE/calls")" == 30 ]] || fail 'The dry run is not retried while policy caches update'

if run PRESENT="coredns" HARDENED=yes HA_DNS=yes 2>/dev/null; then fail 'HA CoreDNS without the spread passes'; fi
run PRESENT="coredns" HARDENED=yes HA_DNS=yes DNS_SPREAD=yes || fail 'HA CoreDNS with the spread fails'
[[ "$(patched)" == "coredns " ]] || fail 'HA CoreDNS is not patched'

run PRESENT="" HARDENED=yes || fail 'A cluster without these workloads fails'
[[ -z "$(patched)" ]] || fail 'An absent workload was patched'

printf '[PASS] System workload hardening\n'
