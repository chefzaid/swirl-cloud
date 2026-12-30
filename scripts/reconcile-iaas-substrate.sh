#!/usr/bin/env bash
# Declarative, idempotent installer for Swirl Cloud IaaS / DBaaS Kubernetes
# operators (Ubicloud + Cozystack parity substrate).
#
# Usage:
#   scripts/reconcile-iaas-substrate.sh --list
#   scripts/reconcile-iaas-substrate.sh --status
#   scripts/reconcile-iaas-substrate.sh [--dry-run] <component> [<component>...]
#
# Components:
#   cnpg        CloudNativePG PostgreSQL operator (postgresql.cnpg.io/v1)
#   cosi        Kubernetes COSI CRDs + default BucketClass (objectstorage.k8s.io/v1alpha1)
#   kubevirt    KubeVirt hypervisor operator + CR (kubevirt.io/v1)
#   cdi         Containerized Data Importer operator + CR (cdi.kubevirt.io/v1beta1)
#   metallb     MetalLB L2/BGP load balancer controller (metallb.io/v1beta1)
#   clickhouse  Altinity ClickHouse operator (clickhouse.altinity.com/v1)
#   mariadb     MariaDB Kubernetes operator (k8s.mariadb.com/v1alpha1)
#   strimzi     Strimzi Kafka operator (kafka.strimzi.io/v1beta2)
#   rabbitmq    RabbitMQ Cluster operator (rabbitmq.com/v1beta1)
#   opensearch  OpenSearch Kubernetes operator (opensearch.opster.io/v1)
#   kamaji      Clastix Kamaji hosted Kubernetes control planes (kamaji.clastix.io/v1alpha1)
#   capi        Cluster API core controller & CRDs (cluster.x-k8s.io/v1beta1)
#   kueue       Kubernetes Kueue job & GPU queueing (kueue.x-k8s.io/v1beta1)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Pinned release versions (update alongside config/third-party-licences.yaml).
CNPG_CHART_VERSION="${CNPG_CHART_VERSION:-0.29.2}"
KUBEVIRT_VERSION="${KUBEVIRT_VERSION:-v1.10.0}"
CDI_VERSION="${CDI_VERSION:-v1.67.0}"
METALLB_CHART_VERSION="${METALLB_CHART_VERSION:-0.16.2}"
CLICKHOUSE_CHART_VERSION="${CLICKHOUSE_CHART_VERSION:-0.25.0}"
MARIADB_CHART_VERSION="${MARIADB_CHART_VERSION:-0.38.0}"
STRIMZI_CHART_VERSION="${STRIMZI_CHART_VERSION:-0.45.0}"
RABBITMQ_CHART_VERSION="${RABBITMQ_CHART_VERSION:-4.4.12}"
OPENSEARCH_CHART_VERSION="${OPENSEARCH_CHART_VERSION:-2.7.0}"
KAMAJI_CHART_VERSION="${KAMAJI_CHART_VERSION:-0.16.1}"
CAPI_VERSION="${CAPI_VERSION:-v1.10.2}"
KUEUE_CHART_VERSION="${KUEUE_CHART_VERSION:-0.21.2}"

DRY_RUN=false
KUBECTL_BIN="${KUBECTL_BIN:-kubectl}"
HELM_BIN="${HELM_BIN:-helm}"

log() { printf '[iaas-substrate] %s\n' "$*"; }
die() { printf '[iaas-substrate] ERROR: %s\n' "$*" >&2; exit 1; }

run_cmd() {
  if [[ "$DRY_RUN" == "true" ]]; then
    printf '[dry-run] %s\n' "$*"
    return 0
  fi
  "$@"
}

ensure_namespace() {
  local ns="$1"
  local pss="${2:-baseline}"
  if [[ "$DRY_RUN" == "true" ]]; then
    printf '[dry-run] ensure namespace %s (pss=%s)\n' "$ns" "$pss"
    return 0
  fi
  "$KUBECTL_BIN" apply -f - <<EOF
apiVersion: v1
kind: Namespace
metadata:
  name: ${ns}
  labels:
    app.kubernetes.io/part-of: swirl-cloud
    pod-security.kubernetes.io/enforce: ${pss}
    pod-security.kubernetes.io/warn: restricted
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: ${ns}
  labels:
    app.kubernetes.io/part-of: swirl-cloud
spec:
  podSelector: {}
  policyTypes:
    - Ingress
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-operator-ingress
  namespace: ${ns}
  labels:
    app.kubernetes.io/part-of: swirl-cloud
spec:
  podSelector: {}
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector: {}
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: infra
          podSelector:
            matchLabels:
              app: prometheus
    - ports:
        - protocol: TCP
          port: 443
        - protocol: TCP
          port: 8443
        - protocol: TCP
          port: 9443
        - protocol: TCP
          port: 10250
EOF
}

node_count() {
  "$KUBECTL_BIN" get nodes --no-headers 2>/dev/null | wc -l | tr -d ' '
}

install_cnpg() {
  local replicas=1
  if [[ "$DRY_RUN" != "true" ]] && [[ "$(node_count)" -ge 3 ]]; then
    replicas=3
  fi
  log "Installing CloudNativePG operator (chart ${CNPG_CHART_VERSION}, replicas=${replicas}) into cnpg-system"
  ensure_namespace cnpg-system restricted
  run_cmd "$HELM_BIN" upgrade --install cloudnative-pg cloudnative-pg \
    --repo https://cloudnative-pg.github.io/charts \
    --version "$CNPG_CHART_VERSION" \
    --namespace cnpg-system \
    -f "${REPO_ROOT}/config/cnpg-iaas-operator-values.yaml" \
    --set "replicaCount=${replicas}" \
    --wait --timeout 10m
}

install_cosi() {
  log "Installing Kubernetes COSI CRDs (objectstorage.k8s.io/v1alpha1) and default BucketClass"
  if [[ "$DRY_RUN" == "true" ]]; then
    printf '[dry-run] apply COSI CRDs and BucketClass/swirl-s3-standard\n'
    return 0
  fi
  "$KUBECTL_BIN" apply -f "${REPO_ROOT}/config/cosi-crds.yaml"
  "$KUBECTL_BIN" wait --for=condition=Established crd/bucketclasses.objectstorage.k8s.io crd/bucketclaims.objectstorage.k8s.io --timeout=60s
  "$KUBECTL_BIN" apply -f - <<'EOF'
apiVersion: objectstorage.k8s.io/v1alpha1
kind: BucketClass
metadata:
  name: swirl-s3-standard
  labels:
    app.kubernetes.io/part-of: swirl-cloud
driverName: garage.cosi.swirl-cloud.io
deletionPolicy: Delete
parameters:
  endpoint: http://garage.infra.svc.cluster.local:3900
  region: eu-west-1
EOF
}

install_kubevirt() {
  log "Installing KubeVirt ${KUBEVIRT_VERSION} into kubevirt"
  ensure_namespace kubevirt privileged
  run_cmd "$KUBECTL_BIN" apply --server-side --force-conflicts -f "https://github.com/kubevirt/kubevirt/releases/download/${KUBEVIRT_VERSION}/kubevirt-operator.yaml"
  if [[ "$DRY_RUN" == "true" ]]; then
    printf '[dry-run] apply KubeVirt CR (auto-detect /dev/kvm)\n'
    return 0
  fi
  "$KUBECTL_BIN" -n kubevirt wait deployment/virt-operator --for=condition=Available --timeout=5m
  local use_emulation="false"
  if [[ ! -e /dev/kvm ]]; then
    use_emulation="true"
  fi
  log "Applying KubeVirt CR (useEmulation=${use_emulation})"
  "$KUBECTL_BIN" apply -f - <<EOF
apiVersion: kubevirt.io/v1
kind: KubeVirt
metadata:
  name: kubevirt
  namespace: kubevirt
spec:
  certificateRotateStrategy: {}
  configuration:
    virtTemplateDeployment:
      enabled: false
    developerConfiguration:
      useEmulation: ${use_emulation}
      featureGates:
        - Snapshot
        - HotplugVolumes
        - LiveMigration
  customizeComponents: {}
  imagePullPolicy: IfNotPresent
  workloadUpdateStrategy: {}
EOF
  "$KUBECTL_BIN" -n kubevirt wait kubevirt/kubevirt --for=condition=Available --timeout=10m
}

install_cdi() {
  log "Installing CDI ${CDI_VERSION} into cdi"
  ensure_namespace cdi privileged
  run_cmd "$KUBECTL_BIN" apply --server-side --force-conflicts -f "https://github.com/kubevirt/containerized-data-importer/releases/download/${CDI_VERSION}/cdi-operator.yaml"
  if [[ "$DRY_RUN" == "true" ]]; then
    printf '[dry-run] apply CDI CR and wait for Available\n'
    return 0
  fi
  "$KUBECTL_BIN" -n cdi wait deployment/cdi-operator --for=condition=Available --timeout=5m
  "$KUBECTL_BIN" apply -f "https://github.com/kubevirt/containerized-data-importer/releases/download/${CDI_VERSION}/cdi-cr.yaml"
  "$KUBECTL_BIN" -n cdi wait cdi/cdi --for=condition=Available --timeout=10m
  "$KUBECTL_BIN" patch storageprofile longhorn --type=merge -p '{"spec":{"snapshotClass":"longhorn-snapshot","cloneStrategy":"snapshot","claimPropertySets":[{"accessModes":["ReadWriteOnce"],"volumeMode":"Filesystem"}]}}' >/dev/null 2>&1 || true
  ensure_namespace swirl-vm-images baseline
}

install_metallb() {
  log "Installing MetalLB (chart ${METALLB_CHART_VERSION}) into metallb-system"
  ensure_namespace metallb-system privileged
  # Use client-side Helm apply (--server-side=false) so MetalLB's controller-mutated
  # conversion webhook caBundle on template-managed CRDs never causes SSA conflicts,
  # scope MetalLB to its own loadBalancerClass so it never competes with K3s ServiceLB
  # on infra/traefik, and keep frr/frrk8s off on single-node L2 so no extra privileged FRR pods run.
  run_cmd "$HELM_BIN" upgrade --install metallb metallb \
    --repo https://metallb.github.io/metallb \
    --version "$METALLB_CHART_VERSION" \
    --namespace metallb-system \
    --server-side=false \
    --set crds.enabled=true \
    --set loadBalancerClass=metallb.io/metallb-class \
    --set speaker.frr.enabled=false \
    --set frrk8s.enabled=false \
    --set controller.securityContext.seccompProfile.type=RuntimeDefault \
    --wait --timeout 5m
}

install_clickhouse() {
  log "Installing Altinity ClickHouse operator (chart ${CLICKHOUSE_CHART_VERSION}) into clickhouse-system"
  ensure_namespace clickhouse-system restricted
  run_cmd "$HELM_BIN" upgrade --install altinity-clickhouse-operator altinity-clickhouse-operator \
    --repo https://docs.altinity.com/clickhouse-operator/ \
    --version "$CLICKHOUSE_CHART_VERSION" \
    --namespace clickhouse-system \
    --set 'configs.files.config\.yaml.watch.namespaces[0]=.*' \
    --set podSecurityContext.runAsNonRoot=true \
    --set podSecurityContext.runAsUser=1000 \
    --set podSecurityContext.runAsGroup=1000 \
    --set podSecurityContext.seccompProfile.type=RuntimeDefault \
    --set operator.containerSecurityContext.allowPrivilegeEscalation=false \
    --set 'operator.containerSecurityContext.capabilities.drop[0]=ALL' \
    --set metrics.containerSecurityContext.allowPrivilegeEscalation=false \
    --set 'metrics.containerSecurityContext.capabilities.drop[0]=ALL' \
    --wait --timeout 5m
}

install_mariadb() {
  log "Installing MariaDB operator (chart ${MARIADB_CHART_VERSION}) into mariadb-operator-system"
  ensure_namespace mariadb-operator-system restricted
  run_cmd "$HELM_BIN" upgrade --install mariadb-operator-crds mariadb-operator-crds \
    --repo https://helm.mariadb.com/mariadb-operator \
    --version "$MARIADB_CHART_VERSION" \
    --namespace mariadb-operator-system \
    --wait --timeout 5m
  run_cmd "$HELM_BIN" upgrade --install mariadb-operator mariadb-operator \
    --repo https://helm.mariadb.com/mariadb-operator \
    --version "$MARIADB_CHART_VERSION" \
    --namespace mariadb-operator-system \
    --wait --timeout 5m
}

install_strimzi() {
  log "Installing Strimzi Kafka operator (chart ${STRIMZI_CHART_VERSION}) into strimzi-system"
  ensure_namespace strimzi-system restricted
  run_cmd "$HELM_BIN" upgrade --install strimzi-cluster-operator oci://quay.io/strimzi-helm/strimzi-kafka-operator \
    --version "$STRIMZI_CHART_VERSION" \
    --namespace strimzi-system \
    --set watchAnyNamespace=true \
    --wait --timeout 5m
}

install_rabbitmq() {
  log "Installing RabbitMQ Cluster operator (chart ${RABBITMQ_CHART_VERSION}) into rabbitmq-system"
  ensure_namespace rabbitmq-system restricted
  run_cmd "$HELM_BIN" upgrade --install rabbitmq-cluster-operator rabbitmq-cluster-operator \
    --repo https://charts.bitnami.com/bitnami \
    --version "$RABBITMQ_CHART_VERSION" \
    --namespace rabbitmq-system \
    --wait --timeout 5m
}

install_opensearch() {
  log "Installing OpenSearch operator (chart ${OPENSEARCH_CHART_VERSION}) into opensearch-system"
  ensure_namespace opensearch-system restricted
  run_cmd "$HELM_BIN" upgrade --install opensearch-operator opensearch-operator \
    --repo https://opensearch-project.github.io/opensearch-k8s-operator/ \
    --version "$OPENSEARCH_CHART_VERSION" \
    --namespace opensearch-system \
    --wait --timeout 5m
}

install_kamaji() {
  if ! "$KUBECTL_BIN" get crd certificates.cert-manager.io >/dev/null 2>&1; then
    log "Installing cert-manager prerequisite into cert-manager namespace"
    ensure_namespace cert-manager restricted
    run_cmd "$HELM_BIN" upgrade --install cert-manager cert-manager \
      --repo https://charts.jetstack.io \
      --version v1.21.3 \
      --namespace cert-manager \
      --set crds.enabled=true \
      -f "${REPO_ROOT}/config/cert-manager-values.yaml" \
      --wait --timeout 5m
  fi
  log "Installing Clastix Kamaji (chart ${KAMAJI_CHART_VERSION}) into kamaji-system"
  ensure_namespace kamaji-system baseline
  run_cmd "$HELM_BIN" upgrade --install kamaji kamaji \
    --repo https://clastix.github.io/charts \
    --version "$KAMAJI_CHART_VERSION" \
    --namespace kamaji-system \
    --set etcd.deploy=true \
    --set etcd.replicas=1 \
    --set podSecurityContext.seccompProfile.type=RuntimeDefault \
    --set 'securityContext.capabilities.drop[0]=ALL' \
    --set securityContext.readOnlyRootFilesystem=true \
    --set resources.requests.memory=128Mi \
    --set resources.limits.memory=512Mi \
    --wait --timeout 5m
}

install_capi() {
  if ! "$KUBECTL_BIN" get crd certificates.cert-manager.io >/dev/null 2>&1; then
    log "Installing cert-manager prerequisite into cert-manager namespace"
    ensure_namespace cert-manager restricted
    run_cmd "$HELM_BIN" upgrade --install cert-manager cert-manager \
      --repo https://charts.jetstack.io \
      --version v1.21.3 \
      --namespace cert-manager \
      --set crds.enabled=true \
      -f "${REPO_ROOT}/config/cert-manager-values.yaml" \
      --wait --timeout 5m
  fi
  log "Installing Cluster API core (${CAPI_VERSION}) into capi-system"
  ensure_namespace capi-system restricted
  if [[ "$DRY_RUN" == "true" ]]; then
    printf '[dry-run] fetch, substitute defaults, and server-side apply Cluster API %s core-components.yaml\n' "${CAPI_VERSION}"
    return 0
  fi
  curl -fsSL --connect-timeout 15 --max-time 120 "https://github.com/kubernetes-sigs/cluster-api/releases/download/${CAPI_VERSION}/core-components.yaml" \
    | python3 -c 'import re, sys; print(re.sub(r"\$\{[A-Z0-9_]+:=([^}]*)\}", r"\1", sys.stdin.read()))' \
    | "$KUBECTL_BIN" apply --server-side --force-conflicts -f -
  "$KUBECTL_BIN" wait --for=condition=Established --timeout=120s crd/machinedeployments.cluster.x-k8s.io
  "$KUBECTL_BIN" -n capi-system rollout status deploy/capi-controller-manager --timeout=180s
}

install_kueue() {
  log "Installing Kubernetes Kueue (chart ${KUEUE_CHART_VERSION}) into kueue-system"
  ensure_namespace kueue-system restricted
  run_cmd "$HELM_BIN" upgrade --install kueue oci://registry.k8s.io/kueue/charts/kueue \
    --version "$KUEUE_CHART_VERSION" \
    --namespace kueue-system \
    --wait --timeout 5m
  if [[ "$DRY_RUN" != "true" ]]; then
    # Grant read-only cronjobs watch so Kueue's informer cache stays healthy AND scope
    # Job webhooks strictly to tenant namespaces so platform CronJobs are never blocked.
    "$KUBECTL_BIN" apply -f - <<'EOF'
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: swirl-kueue-cronjob-reader
  labels:
    app.kubernetes.io/part-of: swirl-cloud
rules:
  - apiGroups: ["batch"]
    resources: ["cronjobs"]
    verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: swirl-kueue-cronjob-reader
  labels:
    app.kubernetes.io/part-of: swirl-cloud
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: swirl-kueue-cronjob-reader
subjects:
  - kind: ServiceAccount
    name: kueue-controller-manager
    namespace: kueue-system
EOF
    "$KUBECTL_BIN" get mutatingwebhookconfiguration kueue-mutating-webhook-configuration -o json \
      | python3 -c 'import json, sys; d = json.load(sys.stdin)
for w in d.get("webhooks", []):
    if w.get("name") in ("mjob.kb.io", "mpod.kb.io", "mdeployment.kb.io", "mstatefulset.kb.io"):
        w["namespaceSelector"] = {"matchLabels": {"swirl-cloud.io/tenant": "true"}}
        w["failurePolicy"] = "Ignore"
print(json.dumps(d))' \
      | "$KUBECTL_BIN" apply -f -
    "$KUBECTL_BIN" get validatingwebhookconfiguration kueue-validating-webhook-configuration -o json \
      | python3 -c 'import json, sys; d = json.load(sys.stdin)
for w in d.get("webhooks", []):
    if w.get("name") in ("vjob.kb.io", "vpod.kb.io", "vdeployment.kb.io", "vstatefulset.kb.io"):
        w["namespaceSelector"] = {"matchLabels": {"swirl-cloud.io/tenant": "true"}}
        w["failurePolicy"] = "Ignore"
print(json.dumps(d))' \
      | "$KUBECTL_BIN" apply -f -
  fi
}

print_status() {
  local crds=(
    "cnpg:clusters.postgresql.cnpg.io"
    "cosi:bucketclaims.objectstorage.k8s.io"
    "kubevirt:virtualmachines.kubevirt.io"
    "cdi:datavolumes.cdi.kubevirt.io"
    "metallb:ipaddresspools.metallb.io"
    "clickhouse:clickhouseinstallations.clickhouse.altinity.com"
    "mariadb:mariadbs.k8s.mariadb.com"
    "strimzi:kafkas.kafka.strimzi.io"
    "rabbitmq:rabbitmqclusters.rabbitmq.com"
    "opensearch:opensearchclusters.opensearch.opster.io"
    "kamaji:tenantcontrolplanes.kamaji.clastix.io"
    "capi:machinedeployments.cluster.x-k8s.io"
    "kueue:clusterqueues.kueue.x-k8s.io"
  )
  printf '%-14s %-52s %s\n' "COMPONENT" "CRD" "STATUS"
  for entry in "${crds[@]}"; do
    local name="${entry%%:*}"
    local crd="${entry#*:}"
    if "$KUBECTL_BIN" get crd "$crd" >/dev/null 2>&1; then
      printf '%-14s %-52s %s\n' "$name" "$crd" "READY"
    else
      printf '%-14s %-52s %s\n' "$name" "$crd" "MISSING"
    fi
  done
}

usage() {
  sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'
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
      --list)
        printf '%s\n' cnpg cosi kubevirt cdi metallb clickhouse mariadb strimzi rabbitmq opensearch kamaji capi kueue
        exit 0
        ;;
      --status)
        print_status
        exit 0
        ;;
      --dry-run)
        DRY_RUN=true
        ;;
      cnpg|cosi|kubevirt|cdi|metallb|clickhouse|mariadb|strimzi|rabbitmq|opensearch|kamaji|capi|kueue)
        targets+=("$1")
        ;;
      *)
        die "Unknown argument or component: $1 (use --list)"
        ;;
    esac
    shift
  done

  if [[ ${#targets[@]} -eq 0 ]]; then
    die "Specify one or more components (use --list)"
  fi

  for comp in "${targets[@]}"; do
    "install_${comp}"
  done
  log "Reconciliation complete for: ${targets[*]}"
}

main "$@"
