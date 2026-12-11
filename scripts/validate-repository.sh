#!/usr/bin/env bash
# One offline deployment gate; --live adds API dry-runs in the active context.
set -euo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIVE=false
while (( $# )); do
    case "$1" in
        --live) LIVE=true ;;
        -h|--help)
            printf 'Usage: scripts/validate-repository.sh [--live]\n\nValidate deployment inputs, rendering and recovery safeguards.\n--live also uses Kubernetes server-side dry-run; it does not install resources.\n'
            exit 0 ;;
        *) printf 'Unknown option: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift
done
cd "$ROOT"
for command in git shellcheck python3 helm promtool ansible-playbook node jq sqlite3 flock openssl; do
    command -v "$command" >/dev/null || { printf 'Required validation tool is missing: %s\n' "$command" >&2; exit 1; }
done
python3 -c 'import yaml' || { printf 'Python PyYAML is required.\n' >&2; exit 1; }
WORK="$(mktemp -d /tmp/swirl-cloud-validation.XXXXXX)"
trap 'rm -r -- "$WORK"' EXIT

mapfile -d '' -t candidates < <(git ls-files -z --cached --others --exclude-standard | LC_ALL=C sort -zu)
source_files=()
shell_scripts=()
for path in "${candidates[@]}"; do
    [[ -f "$path" ]] || continue
    source_files+=("$path")
    if [[ "$path" == *.sh ]]; then
        first_line="$(head -n 1 "$path")"
        if [[ "$first_line" == "#!/bin/sh"* || "$first_line" == "#!/usr/bin/env sh"* ]]; then
            sh -n "$path"
        else
            bash -n "$path"
        fi
        shell_scripts+=("$path")
    fi
done
printf '[PASS] Shell syntax\n'
shellcheck -x "${shell_scripts[@]}"
printf '[PASS] ShellCheck\n'

python3 scripts/validate-manifests.py --output "$WORK/rendered"
for playbook in ansible/*.yml; do
    ansible-playbook -i ansible/inventory --syntax-check "$playbook" > "$WORK/ansible.log" 2>&1 || {
        cat "$WORK/ansible.log" >&2
        exit 1
    }
done
printf '[PASS] Ansible playbook syntax\n'
python3 scripts/release.py notices > "$WORK/THIRD_PARTY_NOTICES"
printf '[PASS] Third-party licence register covers the SBOM\n'
python3 scripts/release.py vex > "$WORK/vex.openvex.json"
printf '[PASS] Vulnerability exceptions name images the release ships\n'

# Safety suites for data-loss, secret-handling and fencing paths; the selection
# is explained in docs/testing.md.
bash tests/test-k3s-backups.sh
bash tests/test-k3s-api-endpoint.sh
bash tests/test-k3s-kubelet-memory.sh
bash tests/test-k3s-oidc.sh
bash tests/test-install-record.sh
bash tests/test-cluster-plan.sh
bash tests/test-enrollment-targets.sh
bash tests/test-render-cluster-config.sh
bash tests/test-node-firewall.sh
bash tests/test-node-access-policy.sh
bash tests/test-admin-credentials.sh
bash tests/test-cloudflare-origin.sh
bash tests/test-cloudflare-api.sh
bash tests/test-cloudflare-access.sh
bash tests/test-gitlab-admin-token.sh
bash tests/test-intrusion-config.sh
bash tests/test-control-plane-enrollment.sh
bash tests/test-host-sshd.sh
bash tests/test-k3s-registry-mirror.sh
bash tests/test-configure-ingress.sh
bash tests/test-node-cost.sh
bash tests/test-lynis-schedule.sh
bash tests/test-evidence-schedule.sh
bash tests/test-first-steps-refresh.sh
bash tests/test-platform-files.sh
bash tests/test-acme-dns.sh
bash tests/test-wipe-node.sh
bash tests/test-configure-local-tls.sh
bash tests/test-system-hardening.sh
bash tests/test-k3s-ha-prepare.sh
bash tests/test-cloudflare-edge.sh
bash tests/test-installer-prompts.sh
bash tests/test-transport-guide.sh
bash tests/test-installer-settings.sh
bash tests/test-platform-release.sh
bash tests/test-control-plane-network.sh
bash tests/test-control-plane-access.sh
bash tests/test-ha-storage-safety.sh
bash tests/test-rotate-k3s-secrets-key.sh
bash tests/test-rotate-k3s-token.sh
bash tests/test-configure-k3s-backups.sh
bash tests/test-audit-cluster-nodes.sh
bash tests/test-tailscale-fleet.sh
bash tests/test-install-k3s-worker.sh
bash tests/test-restore-database.sh
bash tests/test-k3s-installer.sh
bash tests/test-add-k3s-workers.sh
bash tests/test-kafka-start.sh
bash tests/test-clamav-signatures.sh
bash tests/test-node-security-preflight.sh
bash tests/test-configure-tailscale.sh
bash tests/test-application-cluster-preflight.sh
bash tests/test-vault-gitlab-preflight.sh
bash tests/test-host-metrics.sh
bash tests/test-postgres-dump.sh
for suite in test-postgres-ha.py test-kafka-ha.py test-vault-unseal.py test-vault-ha.py test-node-fencing.py \
             test-application-clusters.py test-application-data.py test-environment-onboarding.py test-install-inputs.py \
             test-odoo-website.py test-platform-mail.py test-outage-watch.py test-asset-inventory.py test-sonar-admin.py test-sizing.py \
             test-licence-register.py test-console-i18n.py test-assurance-pack.py \
             test-hardware-health.py test-security-detection.py test-soc-forwarding.py test-portal-gate.py test-control-calendar.py test-change-log.py test-token-expiry.py test-database-audit.py test-signin-probe.py test-page-probe.py test-host-package-scan.py test-admin-access.py test-checkpoint.py test-keycloak-keys.py test-portal-notice.py test-clamav-exporter.py test-clamav-reports.py test-exposure-check.py test-data-subject.py test-incident-report.py test-acceptance-record.py test-service-report.py test-access-sheets.py test-offboarding-plan.py test-smtp.py test-access-review.py test-ci-security.py test-package-usage.py test-processing-records.py test-policy-report.py test-render-identity.py test-compliance-report.py test-cloudflare-tunnel.py test-longhorn-space.py test-verify-high-availability.py test-install-plan.py test-capacity.py test-onboard-repositories.py test-manifest-checks.py test-tui-i18n.py test-readonly-profile.py test-verify-profile.py test-odoo-sso.py test-wipe-installation.py test-release-support.py test-credential-age-exporter.py test-application-mail.py test-password-blacklist.py test-reloader.py test-database-timeouts.py test-application-alerts.py test-expiry-dates.py test-refresh-test-data.py test-first-steps.py test-field-encryption.py test-admin-mfa.py test-game-day.py test-install-inputs-cli.py test-tui-dialog.py test-sonar-discovery.py test-sonar-project-discovery.py test-workload-hardening.py test-ingress-gates.py test-audit-seal.py test-timestamp.py test-configuration-exceptions.py test-intrusion-enforcement.py test-ci-job-applications.py test-apps-platform-secrets.py test-admission-policies.py test-node-metrics-filter.py test-credential-age.py test-k3s-certificates.py test-platform-reports-snapshot.py test-alert-coverage.py test-cluster-topology.py test-secret-arguments.py test-gitlab-ci-variables.py test-repository-sync.py test-ovh-vrack.py test-onboarding-bootstrap.py test-monitoring-rbac.py test-ingress-hosts.py test-onboarding-claims.py test-postgres-login.py test-application-discovery.py test-infra-ingress.py test-acme-certificates.py test-infra-egress.py test-config-checksums.py test-application-observability.py test-post-quantum-transport.py test-help-center.py test-shipped-names.py test-system-support.py test-restore-volume.py test-oscal.py; do
    python3 "tests/$suite"
done
printf '[PASS] Deployment, recovery and release safety suites\n'

if [[ "$LIVE" == true ]]; then
    command -v kubectl >/dev/null || { printf 'kubectl is required for --live.\n' >&2; exit 1; }
    kubectl cluster-info >/dev/null
    live_namespaces="$(kubectl get namespaces -o jsonpath='{.items[*].metadata.name}')"
    live_api_versions="$(kubectl api-versions | tr '\n' ' ')"
    skipped_total=0
    for manifest in "$WORK"/rendered/*.yaml; do
        # Count, not validate, what this cluster cannot hold yet: objects in a
        # namespace the profile declares or in cnpg-system, and CloudNativePG
        # resources before HA activation installs the operator. Anything else fails.
        skipped="$(python3 - "$manifest" "$manifest.live" "$live_namespaces" "$live_api_versions" <<'PY'
import sys, yaml
source, target = sys.argv[1], sys.argv[2]
live, served = set(sys.argv[3].split()), set(sys.argv[4].split())
with open(source) as src:
    documents = [d for d in yaml.safe_load_all(src) if d]
declared = {d["metadata"]["name"] for d in documents if d.get("kind") == "Namespace"}
pending = (declared | {"cnpg-system"}) - live
activation_groups = {"postgresql.cnpg.io"}
kept = [d for d in documents
        if d.get("metadata", {}).get("namespace") not in pending
        and not (d.get("apiVersion", "").split("/")[0] in activation_groups and d.get("apiVersion") not in served)]
with open(target, "w") as dst:
    yaml.safe_dump_all(kept, dst, sort_keys=False)
print(len(documents) - len(kept))
PY
)"
        kubectl apply --dry-run=server -f "$manifest.live" >/dev/null
        skipped_total=$((skipped_total + skipped))
    done
    printf '[PASS] Kubernetes server-side dry-runs (%d objects that need namespaces or CloudNativePG APIs this cluster does not have yet were not validated)\n' "$skipped_total"
fi

git diff --check
if grep -IEq '((cfat|cfut)_[[:alnum:]]{20,}|tskey-(api|auth)-[[:alnum:]_-]{20,}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----)' -- "${source_files[@]}"; then
    printf 'Recognizable token or private key found in repository sources.\n' >&2
    exit 1
fi
printf '[PASS] Patch whitespace and recognizable credential scan\nValidation passed.\n'
