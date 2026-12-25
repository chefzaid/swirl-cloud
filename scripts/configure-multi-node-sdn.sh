#!/usr/bin/env bash
# Multi-Node Production Readiness & Cozystack/Ubicloud Parity Cutover Kit.
#
# Declaratively installs and configures the multi-node production substrate:
#   - kube-ovn   Kube-OVN VPC SDN + OvnEip floating IPs (enables network & public_ip -> 17/17 kinds)
#   - linstor    Piraeus/LINSTOR DRBD replicated NVMe block storage (StorageClass/linstor-drbd)
#   - kata       Kata Containers Firecracker/QEMU microVM RuntimeClass (kata-microvm)
#   - metallb    MetalLB L2/BGP dual-stack IPv4 + IPv6 IPAddressPool & L2Advertisement
#   - cnpg-ha    3-replica HA CloudNativePG control-plane PostgreSQL cutover manifest
#
# Safety guard: Kube-OVN replaces the CNI (Flannel) and MUST NOT be run on a
# live single-node Flannel cluster without --allow-single-node (disrupts pod IPs).
#
# Usage:
#   scripts/configure-multi-node-sdn.sh --status
#   scripts/configure-multi-node-sdn.sh [--dry-run] [--allow-single-node] <module>...
set -euo pipefail

KUBECTL_BIN="${KUBECTL_BIN:-kubectl}"
HELM_BIN="${HELM_BIN:-helm}"
DRY_RUN=false
ALLOW_SINGLE_NODE=false

KUBE_OVN_CHART_VERSION="${KUBE_OVN_CHART_VERSION:-v1.13.10}"
PIRAEUS_CHART_VERSION="${PIRAEUS_CHART_VERSION:-2.7.1}"
IPV4_POOL="${METALLB_IPV4_POOL:-10.240.200.10-10.240.200.250}"
IPV6_POOL="${METALLB_IPV6_POOL:-fd00:5312:200::10-fd00:5312:200::ffff}"

log() { printf '[multi-node-sdn] %s\n' "$*"; }
die() { printf '[multi-node-sdn] ERROR: %s\n' "$*" >&2; exit 1; }

run_cmd() {
  if [[ "$DRY_RUN" == "true" ]]; then
    printf '[dry-run] %s\n' "$*"
    return 0
  fi
  "$@"
}

node_count() {
  "$KUBECTL_BIN" get nodes --no-headers 2>/dev/null | wc -l | tr -d ' '
}

require_multi_node() {
  local component="$1"
  if [[ "$DRY_RUN" == "true" ]] || [[ "$ALLOW_SINGLE_NODE" == "true" ]]; then
    return 0
  fi
  local count
  count="$(node_count)"
  if [[ "$count" -lt 3 ]]; then
    die "${component} requires >= 3 nodes for non-disruptive HA cutover (detected ${count}). Use --dry-run to preview or --allow-single-node on a dedicated lab node."
  fi
}

install_kube_ovn() {
  require_multi_node "kube-ovn"
  log "Installing Kube-OVN (${KUBE_OVN_CHART_VERSION}) dual-stack VPC SDN + OvnEip"
  run_cmd "$HELM_BIN" upgrade --install kube-ovn kube-ovn \
    --repo https://kubeovn.github.io/kube-ovn/ \
    --version "$KUBE_OVN_CHART_VERSION" \
    --namespace kube-system \
    --set dual_stack.enable=true \
    --set func.ENABLE_EIP_SNAT=true \
    --set func.ENABLE_NP=true \
    --wait --timeout 10m
}

install_linstor() {
  require_multi_node "linstor"
  log "Installing Piraeus/LINSTOR DRBD operator (${PIRAEUS_CHART_VERSION})"
  run_cmd "$HELM_BIN" upgrade --install piraeus-operator oci://ghcr.io/piraeusdatastore/piraeus-operator/charts/piraeus \
    --version "$PIRAEUS_CHART_VERSION" \
    --namespace piraeus-datastore --create-namespace \
    --wait --timeout 10m
  if [[ "$DRY_RUN" == "true" ]]; then
    printf '[dry-run] apply StorageClass/linstor-drbd (3-way NVMe sync replication)\n'
    return 0
  fi
  "$KUBECTL_BIN" apply -f - <<'EOF'
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: linstor-drbd
  labels:
    app.kubernetes.io/part-of: swirl-cloud
provisioner: linstor.csi.linbit.com
allowVolumeExpansion: true
reclaimPolicy: Delete
volumeBindingMode: WaitForFirstConsumer
parameters:
  autoPlace: "3"
  storagePool: nvme-thin
  placementPolicy: AutoPlaceTopology
EOF
}

install_kata() {
  log "Registering Kata Containers microVM RuntimeClass (kata-microvm)"
  if [[ "$DRY_RUN" == "true" ]]; then
    printf '[dry-run] apply RuntimeClass/kata-microvm (handler=kata-qemu)\n'
    return 0
  fi
  "$KUBECTL_BIN" apply -f - <<'EOF'
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: kata-microvm
  labels:
    app.kubernetes.io/part-of: swirl-cloud
handler: kata-qemu
scheduling:
  nodeSelector:
    katacontainers.io/kata-runtime: "true"
overhead:
  podFixed:
    memory: "160Mi"
    cpu: "250m"
EOF
}

install_metallb() {
  log "Configuring MetalLB dual-stack IPAddressPool (${IPV4_POOL}, ${IPV6_POOL}) + L2Advertisement"
  if [[ "$DRY_RUN" == "true" ]]; then
    printf '[dry-run] apply MetalLB IPAddressPool/swirl-dualstack-pool (%s, %s) + L2Advertisement\n' "$IPV4_POOL" "$IPV6_POOL"
    return 0
  fi
  "$KUBECTL_BIN" get crd ipaddresspools.metallb.io >/dev/null 2>&1 || die "MetalLB CRDs missing; run scripts/reconcile-iaas-substrate.sh metallb first"
  "$KUBECTL_BIN" apply -f - <<EOF
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata:
  name: swirl-dualstack-pool
  namespace: metallb-system
  labels:
    app.kubernetes.io/part-of: swirl-cloud
spec:
  addresses:
    - ${IPV4_POOL}
    - ${IPV6_POOL}
---
apiVersion: metallb.io/v1beta1
kind: L2Advertisement
metadata:
  name: swirl-dualstack-l2
  namespace: metallb-system
  labels:
    app.kubernetes.io/part-of: swirl-cloud
spec:
  ipAddressPools:
    - swirl-dualstack-pool
EOF
}

install_cnpg_ha() {
  require_multi_node "cnpg-ha"
  log "Applying 3-replica HA CloudNativePG control-plane PostgreSQL cluster (swirl-cp-pg)"
  if [[ "$DRY_RUN" == "true" ]]; then
    printf '[dry-run] apply CloudNativePG Cluster/swirl-cp-pg (3 instances, synchronous quorum) in infra\n'
    return 0
  fi
  "$KUBECTL_BIN" apply -f - <<'EOF'
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata:
  name: swirl-cp-pg
  namespace: infra
  labels:
    app.kubernetes.io/part-of: swirl-cloud
spec:
  instances: 3
  minSyncReplicas: 1
  maxSyncReplicas: 1
  postgresUID: 26
  postgresGID: 26
  storage:
    size: 40Gi
    storageClass: longhorn
  bootstrap:
    initdb:
      database: swirl_control_plane
      owner: swirl_cp
EOF
}

print_status() {
  printf '%-14s %-40s %s\n' "MODULE" "OBJECT" "STATUS"
  local checks=(
    "kube-ovn:crd/subnets.kubeovn.io"
    "linstor:storageclass/linstor-drbd"
    "kata:runtimeclass/kata-microvm"
    "metallb-pool:ipaddresspool.metallb.io/swirl-dualstack-pool -n metallb-system"
    "cnpg-ha:cluster.postgresql.cnpg.io/swirl-cp-pg -n infra"
  )
  for entry in "${checks[@]}"; do
    local name="${entry%%:*}"
    local target="${entry#*:}"
    # shellcheck disable=SC2086
    if "$KUBECTL_BIN" get $target >/dev/null 2>&1; then
      printf '%-14s %-40s %s\n' "$name" "$target" "READY"
    else
      printf '%-14s %-40s %s\n' "$name" "$target" "NOT_CONFIGURED"
    fi
  done
}

usage() {
  sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
}

main() {
  if [[ $# -eq 0 ]]; then
    usage
    exit 1
  fi
  local targets=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --help|-h) usage; exit 0 ;;
      --status) print_status; exit 0 ;;
      --dry-run) DRY_RUN=true ;;
      --allow-single-node) ALLOW_SINGLE_NODE=true ;;
      kube-ovn) targets+=(kube_ovn) ;;
      linstor|kata|metallb) targets+=("$1") ;;
      cnpg-ha) targets+=(cnpg_ha) ;;
      *) die "Unknown argument: $1" ;;
    esac
    shift
  done
  for t in "${targets[@]}"; do
    "install_${t}"
  done
  log "Multi-node parity cutover complete for: ${targets[*]}"
}

main "$@"
