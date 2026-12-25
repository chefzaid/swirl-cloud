#!/usr/bin/env bash
# Compact and defragment the local K3s embedded-etcd member safely (TODO §46).
#
#   scripts/defrag-k3s-etcd.sh [--skip-snapshot] [--dry-run]
#
# No-op on single-node SQLite control planes (exits 0 without touching the host).
# On HA embedded-etcd control planes, requires every cluster member to be
# healthy before taking a pre-defrag snapshot, compacting old revisions, and
# defragmenting ONLY the local endpoint (127.0.0.1:2379), then writes atomic
# node_exporter textfile metrics.
set -Eeuo pipefail
umask 022

SKIP_SNAPSHOT=false
DRY_RUN=false
for arg in "$@"; do
  case "$arg" in
    --skip-snapshot) SKIP_SNAPSHOT=true ;;
    --dry-run) DRY_RUN=true ;;
    -h|--help)
      sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

ETCD_DATA_DIR="${ETCD_DATA_DIR:-/var/lib/rancher/k3s/server/db/etcd}"
ETCD_TLS_DIR="${ETCD_TLS_DIR:-/var/lib/rancher/k3s/server/tls/etcd}"
ETCD_ENDPOINT="${ETCD_ENDPOINT:-https://127.0.0.1:2379}"
ETCDCTL_BIN="${ETCDCTL_BIN:-etcdctl}"
K3S_BIN="${K3S_BIN:-k3s}"
METRICS_DIR="${SWIRL_METRICS_DIR:-/var/lib/node_exporter/textfile_collector}"
METRICS_FILE="$METRICS_DIR/swirl_cloud_etcd_defrag.prom"

info() { printf '[INFO] %s\n' "$*"; }
fail() { printf '[ERROR] %s\n' "$*" >&2; exit 1; }

if [[ ! -d "$ETCD_DATA_DIR" ]]; then
  info "Embedded etcd is not active on this node ($ETCD_DATA_DIR absent); skipping defragmentation."
  exit 0
fi

command -v "$ETCDCTL_BIN" >/dev/null 2>&1 || fail "Required command not found: $ETCDCTL_BIN"
command -v jq >/dev/null 2>&1 || fail "Required command not found: jq"
if [[ "$SKIP_SNAPSHOT" != true ]]; then
  command -v "$K3S_BIN" >/dev/null 2>&1 || fail "Required command not found: $K3S_BIN"
fi

for cert in server-ca.crt server-client.crt server-client.key; do
  [[ -r "$ETCD_TLS_DIR/$cert" ]] || fail "Missing readable etcd TLS file: $ETCD_TLS_DIR/$cert"
done

etcdctl_local() {
  ETCDCTL_API=3 "$ETCDCTL_BIN" \
    --endpoints="$ETCD_ENDPOINT" \
    --cacert="$ETCD_TLS_DIR/server-ca.crt" \
    --cert="$ETCD_TLS_DIR/server-client.crt" \
    --key="$ETCD_TLS_DIR/server-client.key" \
    "$@"
}

# Refuse to defragment if any cluster member is unhealthy so quorum stays protected.
etcdctl_local endpoint health --cluster >/dev/null || \
  fail "Embedded etcd cluster is not fully healthy; aborting defragmentation to protect quorum."

status_before="$(etcdctl_local endpoint status -w json)"
revision="$(jq -er '.[0].Status.header.revision' <<<"$status_before")"
db_before="$(jq -er '.[0].Status.dbSize' <<<"$status_before")"
[[ "$revision" =~ ^[0-9]+$ && "$db_before" =~ ^[0-9]+$ ]] || \
  fail "Unexpected etcd endpoint status payload."

if [[ "$DRY_RUN" == true ]]; then
  info "Dry-run: embedded etcd healthy (revision=$revision, dbSize=${db_before}B); would snapshot, compact, and defragment $ETCD_ENDPOINT."
  exit 0
fi

if [[ "$SKIP_SNAPSHOT" != true ]]; then
  snap_name="pre-defrag-$(date -u +%Y%m%dT%H%M%SZ)"
  info "Taking pre-defrag K3s etcd snapshot ($snap_name)..."
  "$K3S_BIN" etcd-snapshot save --name "$snap_name" >/dev/null
fi

info "Compacting embedded etcd to revision $revision..."
etcdctl_local compact "$revision" >/dev/null

info "Defragmenting local embedded etcd endpoint ($ETCD_ENDPOINT)..."
etcdctl_local defrag --command-timeout=60s >/dev/null

etcdctl_local endpoint health >/dev/null || \
  fail "Local embedded etcd endpoint failed post-defrag health check."

status_after="$(etcdctl_local endpoint status -w json)"
db_after="$(jq -er '.[0].Status.dbSize' <<<"$status_after")"
[[ "$db_after" =~ ^[0-9]+$ ]] || db_after="$db_before"

if [[ -d "$METRICS_DIR" && -w "$METRICS_DIR" ]]; then
  [[ ! -L "$METRICS_FILE" ]] || fail "Refusing to write metrics through symlink: $METRICS_FILE"
  now="$(date -u +%s)"
  tmp="$(mktemp "$METRICS_DIR/.swirl_cloud_etcd_defrag.XXXXXX")"
  trap 'rm -f -- "${tmp:-}"' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  cat >"$tmp" <<EOF
# HELP swirl_cloud_etcd_defrag_last_success_timestamp_seconds Unix timestamp of the last successful local etcd defragmentation.
# TYPE swirl_cloud_etcd_defrag_last_success_timestamp_seconds gauge
swirl_cloud_etcd_defrag_last_success_timestamp_seconds $now
# HELP swirl_cloud_etcd_defrag_db_size_before_bytes Local etcd DB size immediately before defragmentation.
# TYPE swirl_cloud_etcd_defrag_db_size_before_bytes gauge
swirl_cloud_etcd_defrag_db_size_before_bytes $db_before
# HELP swirl_cloud_etcd_defrag_db_size_after_bytes Local etcd DB size immediately after defragmentation.
# TYPE swirl_cloud_etcd_defrag_db_size_after_bytes gauge
swirl_cloud_etcd_defrag_db_size_after_bytes $db_after
EOF
  chmod 0644 "$tmp"
  mv -f "$tmp" "$METRICS_FILE"
  tmp=""
fi

info "Embedded etcd defragmentation completed (dbSize ${db_before}B -> ${db_after}B)."
