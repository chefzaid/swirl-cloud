#!/usr/bin/env bash
# Swirl Cloud entry point.
#
#   ./install.sh                         guided setup hub (terminal UI)
#   ./install.sh --output FILE           hub with a different input file
#   ./install.sh --lang fr|de            hub, installs and status in French or German (also SWIRL_CLOUD_LANG=fr|de)
#   ./install.sh --env-file FILE         unattended install/update from a saved file
#   ./install.sh --env-file FILE --validate-only
#   ... | ./install.sh --env-file FILE --secrets-stdin   secrets as NAME=value lines on stdin
#   ./install.sh --status                verify an installed platform
#   ./install.sh --plan [--env-file FILE]  show installed, missing or drifted stages
#   ./install.sh --support-bundle        private troubleshooting archive (secrets redacted)
#   ./install.sh --compliance [--evidence-pack]  control status for NIS2/ISO 27001/DORA/GDPR/CIS
#   ./install.sh --access-review [--output-dir DIR]  who has access to what, with findings
#   ./install.sh --incident-report --start TIME [--end TIME] [--aware TIME]  evidence and NIS2 drafts
#   ./install.sh --vulnerability-report [--all]  Critical/High vulnerabilities past their deadline
#   ./install.sh --credential-age [--max-age-days N]  when every Vault secret was last written
#   ./install.sh --policy-report         application workloads that break admission policies
#   ./install.sh --processing-records    draft GDPR Article 30 records from the running platform
#   ./install.sh --asset-inventory [--output-dir DIR]  servers, workloads, data stores and suppliers (CSV)
#   ./install.sh --questionnaire caiq-v4 [--live]  catalog controls mapped to a security questionnaire
#   ./install.sh --contract-annex [--generic]  security measures, sub-processors, locations, DORA register
#   ./install.sh --isms-kit --output-dir DIR  policy, risk register, continuity plan, supplier register
#   ./install.sh --admin-access grant|grant-role|guest|revoke|list  time-limited administration, roles and guests
#   ./install.sh --checkpoint create|list|show|delete|rollback  volume snapshots and rollback before/after a risky change
#   ./install.sh --rollback ID [--apply --confirm ID]  roll back volumes to a checkpoint (dry-run by default)
#   ./install.sh --keycloak-keys status|rotate|retire  rotate Keycloak's realm signing keys without signing anyone out
#   ./install.sh --notice add|list|remove  maintenance and incident notices on the portal, for the service's users
#   ./install.sh --data-subject export --subject EMAIL | list  one person's data for a GDPR access request
#   ./install.sh --acceptance --customer NAME [--output FILE]  signed acceptance record of a vendor-assisted install
#   ./install.sh --service-report --month YYYY-MM [--output FILE --sign-key KEY]  monthly availability against the objective
#   ./install.sh --verify-profile [--user readonly-test]  what the read-only profile's account can and cannot do, checked live
#   ./install.sh --wipe [--plan]          erase the installation (platform data and K3s) after typing its domain
#   ./install.sh --restore --archive PATH [--recovery-kit PATH] [--target-domain DOMAIN] [--apply --confirm DOMAIN]  whole installation from archive
#   ./install.sh --restore --only database NAME [--list] [--from TIME] [--in-place]  one PostgreSQL database from a dump
#   ./install.sh --restore --only volume NAMESPACE/CLAIM [--list] [--from TIME]  one volume from its backup, beside the live one
#   ./install.sh --restore --only application APP [--database DB] [--from TIME] [--in-place --confirm APP] [--apply]  one application's DBs & PVCs
#   ./install.sh --export --output DIR --passphrase-file KEYFILE [--schema-only] | --verify-only DIR   full 11-domain sovereign exit export & offline verification
#   ./install.sh --game-day [--namespace apps-int] [--record]  pod-loss drill outside prod
#   ./install.sh --admin-mfa status|require  administrator second factor (optional by default)
#   ./install.sh --it-charter status|bump --version DATE [--apply]  IT charter acceptance status and re-prompting
#   ./install.sh --duty list|done ID     periodic duties: access reviews, drills, reviews (control calendar)
#   ./install.sh --change-log [--since DATE]  changes to the platform and production, with approvers
#   ./install.sh --dora-register --output DIR ...  ESA DORA Register of Information CSV tables
#   ./install.sh --verify-isolation [--json]  multi-tenant cloud isolation canary verification
#   ./install.sh --sovereignty-report --config FILE [--json]  strict EU / SecNumCloud-IaaS sovereignty score
#   ./install.sh --proof-on-demand [--proof NAME] [--sign-key KEY]  sandboxed auditor proofs with signature
#   ./install.sh --tenant [--action render|suspend|offboard] --output DIR FILE  multi-client tenant manifests
#   ./install.sh --trust-page --output DIR [--enable]  opt-in static Trust Page built from live evidence
#   ./install.sh --continuity-pack build|verify ...  signed Continuity & Escrow Pack builder and verifier
#   ./install.sh --fill-questionnaire FORM [--format json|csv]  answer cyber-insurance and SIG Lite forms
#   ./install.sh --cloud ...             Swirl Cloud CLI (VMs, DBs, K8s, networks, billing, hosts, API keys)
#   ./install.sh --import-app --output DIR DIR  import Heroku/Scalingo/Clever/Render/Compose to swirl-app.yaml
#   ./install.sh --compile-app --output DIR FILE  compile swirl-app.yaml into hardened Kubernetes & Argo CD
#   ./install.sh --detect-app --output DIR DIR  zero-Dockerfile runtime detector and EOL policy gate
#   ./install.sh --bill-quote quote|export-focus ...  offline cloud-bill-to-fixed-price quote & FOCUS 1.0 export
#   ./install.sh --import-vmware --output DIR FILE  VMware vSphere/OVF exit & KubeVirt migration planner
#   ./install.sh --tofu plan|apply FILE  declarative OpenTofu HCL bridge targeting any /v1 endpoint
#   ./install.sh --pg-schema ddl|export ...  PostgreSQL 16+ control-plane DDL & SQLite migration exporter
#   ./install.sh --sector-profile list|show|export-env [NAME]  European sector starting-point profiles
#   ./install.sh --upgrade VERSION --current-version CUR [--plan-only]  N-1 -> N platform upgrade preflight & plan
#   ./install.sh --pilot-report --input FILE [--lang en|fr|de] [--sign-key KEY]  signed design-partner pilot scorecard
#   ./install.sh --cloud-console --output DIR [--brand-name NAME]  render zero-CDN static Swirl Cloud web console
#   ./install.sh --sync-cloud-bundle [--output FILE | --apply]  package/sync cloud-control-plane-bundle ConfigMap
#   ./install.sh --cozystack-parity [--json]  verify Cozystack adopt-first CRD & hardening parity
#   ./install.sh --cloud-reference [--output FILE]  generate help-center API, size & runtime reference
#   ./install.sh --telemetry show|on|off|rotate  manage opt-in zero-PII install telemetry (off by default)
set -Eeuo pipefail
umask 077
# K3s's kubectl reads /etc/rancher/k3s/k3s.yaml (root-only) unless KUBECONFIG is
# set; default it to the administrator's copy so runs without a login shell
# (Ansible, ssh commands, timers) reach the cluster too.
if [[ -z "${KUBECONFIG:-}" && -r "$HOME/.kube/config" ]]; then
    export KUBECONFIG="$HOME/.kube/config"
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
    # Every comment line of the header, up to the first command.
    sed -n '3,/^set /s/^# \{0,1\}//p' "${BASH_SOURCE[0]}"
}

# Erasing the installation is the one step that runs as root (sudo ./install.sh --wipe).
if [[ $EUID -eq 0 && "${1:-}" != --wipe ]]; then
    echo "[ERROR] Run ./install.sh as a regular user with sudo rights, not as root (only --wipe runs as root)." >&2
    exit 1
fi

missing_packages() {
    local packages=()
    command -v python3 >/dev/null 2>&1 || packages+=(python3)
    if [[ "${1:-}" == tui ]]; then
        command -v whiptail >/dev/null 2>&1 || packages+=(whiptail)
    fi
    printf '%s\n' "${packages[@]}"
}

ensure_packages() {
    local packages answer
    mapfile -t packages < <(missing_packages "$1")
    [[ ${#packages[@]} -gt 0 && -n "${packages[0]}" ]] || return 0
    command -v apt-get >/dev/null 2>&1 || {
        echo "[ERROR] Install ${packages[*]} with your package manager, then rerun ./install.sh." >&2
        exit 1
    }
    [[ -t 0 ]] || { echo "[ERROR] Missing ${packages[*]}; install them first." >&2; exit 1; }
    read -rp "The setup needs ${packages[*]}. Install with apt-get now? [Y/n] " answer
    [[ "${answer:-Y}" =~ ^[Yy]$ ]] || exit 1
    sudo apt-get update -qq
    sudo apt-get install -y -qq "${packages[@]}"
}

case "${1:-}" in
    --lang)
        [[ $# -ge 2 && ( "$2" == "en" || "$2" == "fr" || "$2" == "de" ) ]] || { echo "[ERROR] --lang must be en, fr or de." >&2; exit 1; }
        export SWIRL_CLOUD_LANG="$2"
        shift 2
        ;;
    --lang=*)
        lang_value="${1#--lang=}"
        [[ "$lang_value" == "en" || "$lang_value" == "fr" || "$lang_value" == "de" ]] || { echo "[ERROR] --lang must be en, fr or de." >&2; exit 1; }
        export SWIRL_CLOUD_LANG="$lang_value"
        shift
        ;;
esac

case "${1:-}" in
    --env-file|--env-file=*)
        ensure_packages engine
        exec "$ROOT/install-control-plane.sh" "$@"
        ;;
    --status)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/verify-platform.py" "$@"
        ;;
    --plan)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/install-plan.py" "$@"
        ;;
    --support-bundle)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/support-bundle.py" "$@"
        ;;
    --compliance)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/compliance-report.py" "$@"
        ;;
    --access-review)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/access-review.py" "$@"
        ;;
    --incident-report)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/incident-report.py" "$@"
        ;;
    --vulnerability-report)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/vulnerability-report.py" "$@"
        ;;
    --credential-age)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/credential-age.py" "$@"
        ;;
    --policy-report)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/policy-report.py" "$@"
        ;;
    --processing-records)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/processing-records.py" "$@"
        ;;
    --asset-inventory)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/asset-inventory.py" "$@"
        ;;
    --questionnaire|--contract-annex|--isms-kit)
        command="${1#--}"
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/assurance-pack.py" "$command" "$@"
        ;;
    --admin-access)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/admin-access.py" "$@"
        ;;
    --game-day)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/game-day.py" "$@"
        ;;
    --admin-mfa)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/admin-mfa.py" "$@"
        ;;
    --it-charter)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/it-charter.py" "$@"
        ;;
    --duty)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/duty.py" "$@"
        ;;
    --change-log)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/change-log.py" "$@"
        ;;
    --dora-register)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/generate-dora-register.py" "$@"
        ;;
    --verify-isolation)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/verify-cloud-isolation.py" "$@"
        ;;
    --sovereignty-report)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/verify-sovereignty-strict.py" "$@"
        ;;
    --proof-on-demand)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/run-proof-on-demand.py" "$@"
        ;;
    --tenant)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/reconcile-tenant.py" "$@"
        ;;
    --trust-page)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/generate-trust-page.py" "$@"
        ;;
    --continuity-pack)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/build-continuity-pack.py" "$@"
        ;;
    --fill-questionnaire)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/fill-questionnaire.py" "$@"
        ;;
    --cloud)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/swirl-cli.py" "$@"
        ;;
    --import-app)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/import-app.py" "$@"
        ;;
    --compile-app)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/compile-app-contract.py" "$@"
        ;;
    --detect-app)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/detect-app-source.py" "$@"
        ;;
    --bill-quote)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/cloud-bill-quote.py" "$@"
        ;;
    --import-vmware)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/import-vmware.py" "$@"
        ;;
    --tofu)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/swirl-tofu-bridge.py" "$@"
        ;;
    --pg-schema)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/lib/cloud_pg_schema.py" "$@"
        ;;
    --sector-profile)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/lib/sector_profiles.py" "$@"
        ;;
    --upgrade)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/upgrade-platform.py" "$@"
        ;;
    --pilot-report)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/pilot-report.py" "$@"
        ;;
    --cloud-console)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/render-cloud-console.py" "$@"
        ;;
    --sync-cloud-bundle)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/sync-cloud-control-plane-bundle.py" "$@"
        ;;
    --cozystack-parity)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/verify-cozystack-parity.py" "$@"
        ;;
    --cloud-reference)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/render-cloud-reference.py" "$@"
        ;;
    --telemetry)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/lib/install_telemetry.py" "$@"
        ;;
    --checkpoint)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/checkpoint.py" "$@"
        ;;
    --rollback)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/checkpoint.py" rollback "$@"
        ;;
    --keycloak-keys)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/rotate-keycloak-keys.py" "$@"
        ;;
    --notice)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/portal-notice.py" "$@"
        ;;
    --data-subject)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/data-subject.py" "$@"
        ;;
    --acceptance)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/acceptance-record.py" "$@"
        ;;
    --service-report)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/service-report.py" "$@"
        ;;
    --verify-profile)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/verify-profile.py" "$@"
        ;;
    --wipe)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/wipe-installation.py" "$@"
        ;;
    --export)
        shift
        ensure_packages engine
        exec python3 "$ROOT/scripts/export-platform.py" "$@"
        ;;
    --restore)
        shift
        # One database or one volume for now; a whole installation follows RESTORE.txt in its archive.
        case "${1:-} ${2:-}" in
            "--only database") shift 2; ensure_packages engine; exec sudo "$ROOT/scripts/restore-database.sh" "$@" ;;
            "--only volume") shift 2; ensure_packages engine; exec python3 "$ROOT/scripts/restore-volume.py" "$@" ;;
            "--only application") shift 2; ensure_packages engine; exec python3 "$ROOT/scripts/restore-application.py" "$@" ;;
            --archive*) ensure_packages engine; exec python3 "$ROOT/scripts/restore-installation.py" "$@" ;;
        esac
        echo "[ERROR] --restore --archive PATH ... OR --restore --only database|volume|application ..." >&2
        exit 1
        ;;
    -h|--help)
        usage
        ;;
    ""|--output|--output=*|--lang|--lang=*)
        [[ -t 0 && -t 1 ]] || { echo "[ERROR] The setup hub needs a terminal; use --env-file for automation." >&2; exit 1; }
        ensure_packages tui
        exec python3 "$ROOT/scripts/install-tui.py" "$@"
        ;;
    *)
        echo "[ERROR] Unknown option: $1" >&2
        usage >&2
        exit 1
        ;;
esac
