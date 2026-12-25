#!/usr/bin/env bash
# Offline guards for scripts/defrag-k3s-etcd.sh and scripts/configure-etcd-defrag.sh:
# no-op on SQLite single-node hosts, aborts when etcd cluster health fails,
# snapshots/compacts/defragments only the local endpoint when healthy, and writes
# atomic Prometheus textfile metrics.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/bin" "$WORK/tls" "$WORK/metrics"
touch "$WORK/tls/server-ca.crt" "$WORK/tls/server-client.crt" "$WORK/tls/server-client.key"

# 1. Single-node SQLite host (no ETCD_DATA_DIR): clean no-op with exit 0.
out="$(ETCD_DATA_DIR="$WORK/missing-etcd" bash "$REPO_ROOT/scripts/defrag-k3s-etcd.sh")"
[[ "$out" == *"skipping defragmentation"* ]] || { echo "Expected SQLite skip message, got: $out" >&2; exit 1; }

# Prepare fake etcdctl and k3s binaries.
LOG="$WORK/calls.log"
cat >"$WORK/bin/etcdctl" <<'EOF'
#!/usr/bin/env bash
printf 'etcdctl %s\n' "$*" >> "$CALL_LOG"
if [[ "$*" == *"endpoint health --cluster"* ]]; then
  [[ "${FAKE_CLUSTER_HEALTHY:-true}" == true ]] && exit 0 || exit 1
fi
if [[ "$*" == *"endpoint status"* ]]; then
  if [[ -f "$CALL_LOG.defragged" ]]; then
    echo '[{"Status":{"header":{"revision":4200},"dbSize":52428800}}]'
  else
    echo '[{"Status":{"header":{"revision":4200},"dbSize":209715200}}]'
  fi
  exit 0
fi
if [[ "$*" == *"defrag"* ]]; then
  touch "$CALL_LOG.defragged"
  exit 0
fi
exit 0
EOF
cat >"$WORK/bin/k3s" <<'EOF'
#!/usr/bin/env bash
printf 'k3s %s\n' "$*" >> "$CALL_LOG"
exit 0
EOF
chmod +x "$WORK/bin/etcdctl" "$WORK/bin/k3s"
mkdir -p "$WORK/etcd-data"

# 2. Unhealthy cluster aborts before taking snapshot or defragmenting.
if CALL_LOG="$LOG" FAKE_CLUSTER_HEALTHY=false \
   ETCD_DATA_DIR="$WORK/etcd-data" ETCD_TLS_DIR="$WORK/tls" \
   ETCDCTL_BIN="$WORK/bin/etcdctl" K3S_BIN="$WORK/bin/k3s" \
   SWIRL_METRICS_DIR="$WORK/metrics" \
   bash "$REPO_ROOT/scripts/defrag-k3s-etcd.sh" >/dev/null 2>&1; then
  echo "Expected unhealthy cluster to abort defragmentation" >&2
  exit 1
fi
! grep -q "defrag" "$LOG" || { echo "Defrag must not run on unhealthy cluster" >&2; exit 1; }

# 3. Healthy HA embedded-etcd node runs snapshot -> compact -> local defrag -> metrics.
: >"$LOG"
CALL_LOG="$LOG" FAKE_CLUSTER_HEALTHY=true \
ETCD_DATA_DIR="$WORK/etcd-data" ETCD_TLS_DIR="$WORK/tls" \
ETCDCTL_BIN="$WORK/bin/etcdctl" K3S_BIN="$WORK/bin/k3s" \
SWIRL_METRICS_DIR="$WORK/metrics" \
bash "$REPO_ROOT/scripts/defrag-k3s-etcd.sh" >/dev/null

grep -q 'k3s etcd-snapshot save --name pre-defrag-' "$LOG"
grep -q 'compact 4200' "$LOG"
grep -q 'endpoints=https://127.0.0.1:2379.*defrag --command-timeout=60s' "$LOG"
grep -q '^swirl_cloud_etcd_defrag_db_size_before_bytes 209715200$' "$WORK/metrics/swirl_cloud_etcd_defrag.prom"
grep -q '^swirl_cloud_etcd_defrag_db_size_after_bytes 52428800$' "$WORK/metrics/swirl_cloud_etcd_defrag.prom"

# 4. Systemd unit hardening and syntax checks.
bash -n "$REPO_ROOT/scripts/defrag-k3s-etcd.sh" "$REPO_ROOT/scripts/configure-etcd-defrag.sh"
grep -q '^NoNewPrivileges=true$' "$REPO_ROOT/config/host/swirl-cloud-etcd-defrag.service"
grep -q '^ProtectSystem=strict$' "$REPO_ROOT/config/host/swirl-cloud-etcd-defrag.service"
grep -q '^RandomizedDelaySec=2h$' "$REPO_ROOT/config/host/swirl-cloud-etcd-defrag.timer"

echo "PASS: etcd defragmentation checks"
