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
printf '#!/usr/bin/env bash\necho "helm $*" >> "$CALLS"\n' > "$BIN/helm"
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

run vault || fail 'Vault fails'
line="$(install_line vault)"
[[ "$line" == *"--version $DEFAULT_VAULT_CHART_VERSION "* && "$line" == *"injector.enabled=false"* && "$line" != *" --wait"* ]] || \
    fail "Unexpected Vault install (a sealed Vault cannot pass --wait): $line"

for bad in "argocd --namespace Bad_Name" "argocd --namespace" "argocd --other" "unknown"; do
    if run "$bad" 2>/dev/null; then fail "'$bad' is accepted"; fi
done
if run argocd HIGH_AVAILABILITY_ENABLED=maybe 2>/dev/null; then fail 'An invalid HA mode is accepted'; fi
[[ ! -e "$STATE/calls" ]] || ! grep -q '^helm upgrade' "$STATE/calls" || fail 'Helm ran after a refusal'

printf '[PASS] Platform release reconcile\n'
