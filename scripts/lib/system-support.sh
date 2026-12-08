# shellcheck shell=bash
# The systems installations are tested on: SUPPORTED_SYSTEMS (ID-VERSION_ID from
# os-release) and SUPPORTED_ARCHITECTURES in config/platform.env, also read by the
# setup hub (scripts/lib/tui_checks.py); docs/deployment.md#support-matrix.

# system_support_problem [OS_RELEASE_FILE] [ARCHITECTURE]: prints why this system
# is not a tested one and returns 1, or prints nothing and returns 0.
system_support_problem() {
    local release_file="${1:-/etc/os-release}" architecture="${2:-$(uname -m)}" id="" version="" system
    if [[ -r "$release_file" ]]; then
        id="$(sed -n 's/^ID=//p' "$release_file" | tr -d '"' | head -n 1)"
        version="$(sed -n 's/^VERSION_ID=//p' "$release_file" | tr -d '"' | head -n 1)"
    fi
    system="${id:-unknown}-${version:-unknown}"
    if [[ ",${SUPPORTED_SYSTEMS:-}," != *",$system,"* ]]; then
        printf 'This system (%s) is not one installations are tested on (%s)' "$system" "${SUPPORTED_SYSTEMS//,/, }"
        return 1
    fi
    if [[ ",${SUPPORTED_ARCHITECTURES:-}," != *",$architecture,"* ]]; then
        printf 'This architecture (%s) is not tested (%s)' "$architecture" "${SUPPORTED_ARCHITECTURES//,/, }"
        return 1
    fi
}
