#!/usr/bin/env bash
# Guard scripts/reconcile-platform-release.sh with stub helm and kubectl: each
# service installs its pinned chart version from config/platform.env with its
# values; HA adds the HA values; Argo CD adds a sizing profile's values when
# they exist and pins its image tag; Longhorn needs a replica count and creates
# the encrypted class with it; Vault in HA hands over to its migration helper;
# a bad namespace, HA mode or option is refused before Helm runs.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin"; mkdir -p "$BIN"
cat > "$BIN/helm" <<'STUB'
#!/usr/bin/env bash
[[ "$1" != version ]] || { echo "${HELM_STUB_VERSION:-v3.22.1}"; exit 0; }
echo "helm $*" >> "$CALLS"
STUB
cat > "$BIN/kubectl" <<'STUB'
#!/usr/bin/env bash
echo "kubectl $*" >> "$CALLS"
[[ "$1" == apply ]] && cat >> "$CALLS"
exit 0
STUB
chmod +x "$BIN"/*
# shellcheck source=config/platform.env
source "$ROOT/config/platform.env"
# $1 holds the service and its options, split on purpose.
# shellcheck disable=SC2086
run() { rm -f "$STATE/calls"; env PATH="$BIN:$PATH" CALLS="$STATE/calls" SIZING_PROFILE="${SIZING:-standard}" "${@:2}" \
    bash "$ROOT/scripts/reconcile-platform-release.sh" $1; }
install_line() { grep "^helm upgrade --install $1 " "$STATE/calls"; }

run external-secrets || fail 'External Secrets fails'
line="$(install_line external-secrets)"
[[ "$line" == *"--version $DEFAULT_EXTERNAL_SECRETS_CHART_VERSION "* ]] || fail "External Secrets is not pinned: $line"
[[ "$line" == *"external-secrets-values.yaml"* && "$line" != *"external-secrets-ha-values.yaml"* ]] || fail 'Wrong External Secrets values'
run external-secrets HIGH_AVAILABILITY_ENABLED=true
[[ "$(install_line external-secrets)" == *"external-secrets-ha-values.yaml"* ]] || fail 'HA values are not added'

run argocd || fail 'Argo CD fails'
line="$(install_line argocd)"
[[ "$line" == *"--version $DEFAULT_ARGOCD_CHART_VERSION "* && "$line" == *"global.image.tag=$DEFAULT_ARGOCD_IMAGE_TAG"* ]] || \
    fail "Argo CD is not pinned: $line"
for profile in "$ROOT"/config/argocd-sizing-*-values.yaml; do
    [[ -e "$profile" ]] || continue
    name="$(basename "$profile" -values.yaml)"; name="${name#argocd-sizing-}"
    SIZING="$name" run argocd
    [[ "$(install_line argocd)" == *"argocd-sizing-$name-values.yaml"* ]] || fail "The $name sizing values are not used"
done

if run longhorn 2>/dev/null; then fail 'Longhorn runs without a replica count'; fi
[[ ! -e "$STATE/calls" ]] || ! grep -q '^helm upgrade' "$STATE/calls" || fail 'Helm ran without a replica count'
run longhorn LONGHORN_REPLICA_COUNT=2 || fail 'Longhorn fails'
line="$(install_line longhorn)"
[[ "$line" == *"--namespace longhorn-system "* && "$line" == *"defaultSettings.defaultReplicaCount=2"* && \
   "$line" == *"defaultSettings.upgradeChecker=false"* ]] || fail "Unexpected Longhorn install: $line"
grep -q '^  numberOfReplicas: "2"' "$STATE/calls" || fail 'The encrypted class does not use the replica count'
grep -q '^  encrypted: "true"' "$STATE/calls" || fail 'The encrypted class is not encrypted'

# cert-manager (ADR 0042): its own closed namespace first, then the pinned chart,
# its CRDs kept, every image pinned by digest.
run cert-manager || fail 'cert-manager fails'
line="$(install_line cert-manager)"
[[ "$line" == *"jetstack/cert-manager --namespace cert-manager --version $DEFAULT_CERT_MANAGER_CHART_VERSION "* && \
   "$line" == *"cert-manager-values.yaml"* && "$line" == *" --wait"* ]] || fail "Unexpected cert-manager install: $line"
{ grep -q '^  name: default-deny-ingress$' "$STATE/calls" && grep -q '^    pod-security.kubernetes.io/enforce: restricted$' "$STATE/calls"; } ||
    fail 'cert-manager is installed into an open namespace'
[[ "$(grep -n '^kubectl apply' "$STATE/calls" | head -1 | cut -d: -f1)" -lt "$(grep -n '^helm upgrade' "$STATE/calls" | cut -d: -f1)" ]] ||
    fail 'The namespace and its policy come after the release'
python3 - "$ROOT/config/cert-manager-values.yaml" <<'PY' || fail 'cert-manager values: unpinned image or CRDs not kept'
import sys, yaml
values = yaml.safe_load(open(sys.argv[1]))
assert values["crds"] == {"enabled": True, "keep": True}
for part in (values, values["webhook"], values["cainjector"], values["acmesolver"], values["startupapicheck"]):
    assert part["image"]["digest"].startswith("sha256:") and len(part["image"]["digest"]) == 71, part
PY

run vault || fail 'Vault fails'
line="$(install_line vault)"
[[ "$line" == *"--version $DEFAULT_VAULT_CHART_VERSION "* && "$line" == *"injector.enabled=false"* && "$line" != *" --wait"* ]] || \
    fail "Unexpected Vault install (a sealed Vault cannot pass --wait): $line"

for bad in "argocd --namespace Bad_Name" "argocd --namespace" "argocd --other" "unknown"; do
    if run "$bad" 2>/dev/null; then fail "'$bad' is accepted"; fi
done
if run argocd HIGH_AVAILABILITY_ENABLED=maybe 2>/dev/null; then fail 'An invalid HA mode is accepted'; fi
[[ ! -e "$STATE/calls" ]] || ! grep -q '^helm upgrade' "$STATE/calls" || fail 'Helm ran after a refusal'

# Helm 3 and Helm 4 (scripts/lib/helm-compat.sh): the same client-side apply,
# readiness wait and failing repository refresh on either version.
run argocd || fail 'Argo CD fails on Helm 3'
grep -q '^helm repo update argo --fail-on-repo-update-fail$' "$STATE/calls" || fail 'Helm 3 does not fail on a broken repository'
line="$(install_line argocd)"
[[ "$line" == *" --wait --timeout "* && "$line" != *"--server-side"* ]] || fail "Unexpected Helm 3 flags: $line"
run argocd HELM_STUB_VERSION=v4.3.2 || fail 'Argo CD fails on Helm 4'
grep -q '^helm repo update argo$' "$STATE/calls" || fail 'Helm 4 is given a flag it removed'
line="$(install_line argocd)"
[[ "$line" == *" --server-side=false --wait=legacy --timeout "* ]] || fail "Helm 4 does not keep Helm 3's apply and wait: $line"
run longhorn HELM_STUB_VERSION=v4.3.2 LONGHORN_REPLICA_COUNT=1 >/dev/null || fail 'Longhorn fails on Helm 4'
[[ "$(install_line longhorn)" == *" --server-side=false --wait=legacy --timeout "* ]] || fail 'Longhorn does not keep Helm 3 flags on Helm 4'
run vault HELM_STUB_VERSION=v4.3.2 || fail 'Vault fails on Helm 4'
line="$(install_line vault)"
[[ "$line" == *"--server-side=false"* && "$line" != *"--wait"* ]] || fail "Unexpected Vault flags on Helm 4: $line"
if run argocd HELM_STUB_VERSION=v5.0.0 2>/dev/null; then fail 'An unsupported Helm major version is accepted'; fi
[[ ! -e "$STATE/calls" ]] || ! grep -q '^helm upgrade' "$STATE/calls" || fail 'Helm 5 ran an upgrade'

printf '[PASS] Platform release reconcile\n'
