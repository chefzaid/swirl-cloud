# shellcheck shell=bash
# Helm 3 and Helm 4 behave the same through these helpers (TODO › Helm 4).
#
# Helm 4 applies new releases server-side and waits with kstatus by default,
# and `helm repo update` fails on a broken repository without being asked
# (Helm 3 needed --fail-on-repo-update-fail, which Helm 4 removed). Until
# server-side apply is rehearsed against this platform's releases, upgrades
# keep Helm 3's client-side apply and readiness checks on either version.
#
#   source scripts/lib/helm-compat.sh
#   helm_repo_update NAME
#   helm upgrade --install ... "${HELM_APPLY[@]}" "${HELM_WAIT[@]}" --timeout 10m

helm_major_version() {
    local version
    version="$(helm version --template '{{.Version}}' 2>/dev/null)" || return 1
    [[ "$version" =~ ^v([0-9]+)\. ]] || return 1
    printf '%s\n' "${BASH_REMATCH[1]}"
}

# Sourced only: a failure returns to the sourcing script, whose `set -e` stops it.
HELM_MAJOR="$(helm_major_version)" || { echo 'ERROR: cannot read the Helm version (helm version).' >&2; return 1; }
# The arrays are read by the scripts that source this file.
# shellcheck disable=SC2034
case "$HELM_MAJOR" in
    3) HELM_APPLY=(); HELM_WAIT=(--wait) ;;
    4) HELM_APPLY=(--server-side=false); HELM_WAIT=(--wait=legacy) ;;
    *) echo "ERROR: Helm $HELM_MAJOR is not supported; use Helm 3 or 4." >&2; return 1 ;;
esac
export HELM_MAJOR

# Refresh one repository's index; fails when it cannot be downloaded.
helm_repo_update() {
    if [[ "$HELM_MAJOR" == 3 ]]; then
        helm repo update "$@" --fail-on-repo-update-fail
    else
        helm repo update "$@"
    fi
}
