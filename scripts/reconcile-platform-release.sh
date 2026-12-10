#!/usr/bin/env bash
# Shared Helm installation and readiness operations for platform entrypoints.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=../config/platform.env
source "$REPO_ROOT/config/platform.env"

usage() {
    cat <<'EOF'
Usage: reconcile-platform-release.sh SERVICE [--namespace NAME]

Services: longhorn, vault, external-secrets, argocd, cert-manager, wait-vault-stack

Uses the shared platform.env versions/timeouts and their existing environment
overrides. Longhorn requires LONGHORN_REPLICA_COUNT from the topology policy.
VAULT_VALUES_FILE and ARGOCD_VALUES_FILE select rendered chart values.
HIGH_AVAILABILITY_ENABLED selects the existing Vault migration helper and the
External Secrets/Argo CD HA values. Vault readiness stays separate from install:
call wait-vault-stack after applying Vault resources and before bootstrapping it.
cert-manager (TLS_SOURCE=acme, ADR 0042) installs into its own namespace,
cert-manager, with the platform's default-deny ingress.
EOF
}
error() { printf '[ERROR] %s\n' "$*" >&2; exit 1; }

SERVICE="${1:-}"
case "$SERVICE" in
    -h|--help) usage; exit 0 ;;
    longhorn|vault|external-secrets|argocd|cert-manager|wait-vault-stack) shift ;;
    *) usage >&2; exit 1 ;;
esac
NAMESPACE=infra
[[ "$SERVICE" != longhorn ]] || NAMESPACE=longhorn-system
[[ "$SERVICE" != cert-manager ]] || NAMESPACE=cert-manager
while [[ $# -gt 0 ]]; do
    case "$1" in
        --namespace) shift; [[ $# -gt 0 ]] || error "Missing namespace"; NAMESPACE="$1" ;;
        -h|--help) usage; exit 0 ;;
        *) error "Unknown option: $1" ;;
    esac
    shift
done
[[ "$NAMESPACE" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ && ${#NAMESPACE} -le 63 ]] || error "Invalid namespace"
HIGH_AVAILABILITY_ENABLED="${HIGH_AVAILABILITY_ENABLED:-false}"
[[ "$HIGH_AVAILABILITY_ENABLED" == true || "$HIGH_AVAILABILITY_ENABLED" == false ]] || error "Invalid HA mode"
command -v kubectl >/dev/null || error "kubectl is required"

if [[ "$SERVICE" == wait-vault-stack ]]; then
    kubectl wait --for=jsonpath='{.status.phase}'=Running pod/vault-0 \
        -n "$NAMESPACE" --timeout="${VAULT_WAIT_TIMEOUT:-$DEFAULT_VAULT_WAIT_TIMEOUT}"
    kubectl wait --for=condition=ready pod -l app.kubernetes.io/name=external-secrets \
        -n "$NAMESPACE" --timeout="${VAULT_WAIT_TIMEOUT:-$DEFAULT_VAULT_WAIT_TIMEOUT}"
    exit 0
fi

command -v helm >/dev/null || error "helm is required"
# shellcheck source=lib/helm-compat.sh
source "$SCRIPT_DIR/lib/helm-compat.sh"
values=()
case "$SERVICE" in
    longhorn)
        [[ "${LONGHORN_REPLICA_COUNT:-}" =~ ^[1-9][0-9]*$ ]] || error "Set LONGHORN_REPLICA_COUNT from the cluster topology policy"
        repository=longhorn
        repository_url=https://charts.longhorn.io
        ;;
    vault)
        VAULT_VALUES_FILE="${VAULT_VALUES_FILE:-$REPO_ROOT/config/vault-values.yaml}"
        [[ -r "$VAULT_VALUES_FILE" ]] || error "Vault values are missing: $VAULT_VALUES_FILE"
        repository=hashicorp
        repository_url=https://helm.releases.hashicorp.com
        ;;
    external-secrets)
        repository=external-secrets
        repository_url=https://charts.external-secrets.io
        values=(--values "$REPO_ROOT/config/external-secrets-values.yaml")
        [[ "$HIGH_AVAILABILITY_ENABLED" != true ]] || values+=(--values "$REPO_ROOT/config/external-secrets-ha-values.yaml")
        ;;
    cert-manager)
        repository=jetstack
        repository_url=https://charts.jetstack.io
        values=(--values "$REPO_ROOT/config/cert-manager-values.yaml")
        ;;
    argocd)
        ARGOCD_VALUES_FILE="${ARGOCD_VALUES_FILE:-$REPO_ROOT/config/argocd-values.yaml}"
        [[ -r "$ARGOCD_VALUES_FILE" ]] || error "Argo CD values are missing: $ARGOCD_VALUES_FILE"
        repository=argo
        repository_url=https://argoproj.github.io/argo-helm
        values=(--values "$ARGOCD_VALUES_FILE")
        [[ "$HIGH_AVAILABILITY_ENABLED" != true ]] || values+=(--values "$REPO_ROOT/config/argocd-ha-values.yaml")
        # The sizing profile (TODO §26): as chosen, else as the platform records it.
        sizing="${SIZING_PROFILE:-$(python3 "$REPO_ROOT/scripts/lib/sizing.py" recorded)}"
        if [[ -n "$sizing" && "$sizing" != standard && -r "$REPO_ROOT/config/argocd-sizing-$sizing-values.yaml" ]]; then
            values+=(--values "$REPO_ROOT/config/argocd-sizing-$sizing-values.yaml")
        fi
        ;;
esac
helm repo add "$repository" "$repository_url" --force-update >/dev/null
helm_repo_update "$repository" >/dev/null

case "$SERVICE" in
    longhorn)
        helm upgrade --install longhorn longhorn/longhorn \
            --namespace "$NAMESPACE" --create-namespace \
            --version "${LONGHORN_CHART_VERSION:-$DEFAULT_LONGHORN_CHART_VERSION}" \
            --set "defaultSettings.defaultReplicaCount=$LONGHORN_REPLICA_COUNT" \
            --set "persistence.defaultClassReplicaCount=$LONGHORN_REPLICA_COUNT" \
            --set defaultSettings.defaultDataLocality=best-effort \
            --set defaultSettings.concurrentAutomaticEngineUpgradePerNodeLimit=1 \
            --set defaultSettings.storageMinimalAvailablePercentage=20 \
            --set defaultSettings.storageOverProvisioningPercentage=110 \
            --set defaultSettings.upgradeChecker=false \
            --set "longhornGlobalManager.replicas=$LONGHORN_REPLICA_COUNT" \
            "${HELM_APPLY[@]}" "${HELM_WAIT[@]}" --timeout "${LONGHORN_HELM_TIMEOUT:-$DEFAULT_LONGHORN_HELM_TIMEOUT}"
        kubectl patch storageclass longhorn -p \
            '{"metadata":{"annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}'
        kubectl patch storageclass local-path -p \
            '{"metadata":{"annotations":{"storageclass.kubernetes.io/is-default-class":"false"}}}' 2>/dev/null || true
        kubectl wait --for=condition=ready pod -l app=longhorn-manager \
            -n "$NAMESPACE" --timeout="${LONGHORN_POD_WAIT_TIMEOUT:-$DEFAULT_LONGHORN_POD_WAIT_TIMEOUT}"
        # Instance managers keep their CPU request while engines run; Longhorn
        # applies the new value when they are next recreated (upgrades, restarts).
        guaranteed_cpu="${LONGHORN_GUARANTEED_INSTANCE_MANAGER_CPU:-$DEFAULT_LONGHORN_GUARANTEED_INSTANCE_MANAGER_CPU}"
        kubectl -n "$NAMESPACE" patch settings.longhorn.io guaranteed-instance-manager-cpu --type merge \
            -p "{\"value\":\"{\\\"v1\\\":\\\"$guaranteed_cpu\\\",\\\"v2\\\":\\\"12\\\"}\"}"
        # Opt-in encrypted volumes; the key Secret comes from Vault through the
        # longhorn-volume-encryption ExternalSecret in infra (docs/security.md).
        kubectl apply -f - <<EOF
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: longhorn-encrypted
provisioner: driver.longhorn.io
allowVolumeExpansion: true
reclaimPolicy: Delete
volumeBindingMode: Immediate
parameters:
  numberOfReplicas: "$LONGHORN_REPLICA_COUNT"
  staleReplicaTimeout: "30"
  fsType: ext4
  dataLocality: best-effort
  encrypted: "true"
  csi.storage.k8s.io/provisioner-secret-name: longhorn-volume-encryption
  csi.storage.k8s.io/provisioner-secret-namespace: infra
  csi.storage.k8s.io/node-publish-secret-name: longhorn-volume-encryption
  csi.storage.k8s.io/node-publish-secret-namespace: infra
  csi.storage.k8s.io/node-stage-secret-name: longhorn-volume-encryption
  csi.storage.k8s.io/node-stage-secret-namespace: infra
  csi.storage.k8s.io/node-expand-secret-name: longhorn-volume-encryption
  csi.storage.k8s.io/node-expand-secret-namespace: infra
EOF
        ;;
    vault)
        if [[ "$HIGH_AVAILABILITY_ENABLED" == true ]]; then
            exec "$SCRIPT_DIR/configure-vault-ha.sh" --namespace "$NAMESPACE" \
                --values "$VAULT_VALUES_FILE" --chart-version "${VAULT_CHART_VERSION:-$DEFAULT_VAULT_CHART_VERSION}"
        fi
        # A sealed Vault cannot pass Helm --wait before its separate bootstrap.
        helm upgrade --install vault hashicorp/vault \
            --namespace "$NAMESPACE" --version "${VAULT_CHART_VERSION:-$DEFAULT_VAULT_CHART_VERSION}" \
            --values "$VAULT_VALUES_FILE" "${HELM_APPLY[@]}" \
            --set injector.enabled=false \
            --set server.ha.enabled=true \
            --set server.ha.raft.enabled=true \
            --set server.ha.replicas=1 \
            --set server.dataStorage.storageClass=longhorn \
            --set server.statefulSet.securityContext.pod.runAsNonRoot=true \
            --set server.statefulSet.securityContext.pod.runAsUser=100 \
            --set server.statefulSet.securityContext.pod.runAsGroup=1000 \
            --set server.statefulSet.securityContext.pod.fsGroup=1000 \
            --set-string server.statefulSet.securityContext.pod.seccompProfile.type=RuntimeDefault \
            --set server.statefulSet.securityContext.container.allowPrivilegeEscalation=false \
            --set 'server.statefulSet.securityContext.container.capabilities.drop[0]=ALL'
        ;;
    external-secrets)
        helm upgrade --install external-secrets external-secrets/external-secrets \
            --namespace "$NAMESPACE" --version "${EXTERNAL_SECRETS_CHART_VERSION:-$DEFAULT_EXTERNAL_SECRETS_CHART_VERSION}" \
            "${values[@]}" --set installCRDs=true \
            "${HELM_APPLY[@]}" "${HELM_WAIT[@]}" --timeout "${EXTERNAL_SECRETS_HELM_TIMEOUT:-$DEFAULT_EXTERNAL_SECRETS_HELM_TIMEOUT}"
        ;;
    cert-manager)
        # Its own namespace, closed to other namespaces like the platform's: the
        # API server's webhook calls come from the node, which is always admitted.
        kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Namespace
metadata:
  name: $NAMESPACE
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: latest
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: $NAMESPACE
spec:
  podSelector: {}
  policyTypes: [Ingress]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-prometheus
  namespace: $NAMESPACE
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/instance: cert-manager
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: infra
          podSelector:
            matchLabels:
              app: prometheus
      ports:
        - {port: 9402, protocol: TCP}
EOF
        helm upgrade --install cert-manager jetstack/cert-manager \
            --namespace "$NAMESPACE" --version "${CERT_MANAGER_CHART_VERSION:-$DEFAULT_CERT_MANAGER_CHART_VERSION}" \
            "${values[@]}" "${HELM_APPLY[@]}" "${HELM_WAIT[@]}" \
            --timeout "${CERT_MANAGER_HELM_TIMEOUT:-$DEFAULT_CERT_MANAGER_HELM_TIMEOUT}"
        ;;
    argocd)
        helm upgrade --install argocd argo/argo-cd \
            --namespace "$NAMESPACE" --version "${ARGOCD_CHART_VERSION:-$DEFAULT_ARGOCD_CHART_VERSION}" \
            "${values[@]}" --set-string "global.image.tag=${ARGOCD_IMAGE_TAG:-$DEFAULT_ARGOCD_IMAGE_TAG}" \
            "${HELM_APPLY[@]}" "${HELM_WAIT[@]}" --timeout "${ARGOCD_HELM_TIMEOUT:-$DEFAULT_ARGOCD_HELM_TIMEOUT}"
        ;;
esac
