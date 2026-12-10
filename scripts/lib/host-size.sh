# shellcheck shell=bash
# The first control plane's minimum size: MINIMUM_CPUS, MINIMUM_MEMORY_GIB and
# MINIMUM_FREE_DISK_GIB in config/platform.env, also read by the setup hub
# (scripts/lib/tui_checks.py); docs/deployment.md#support-matrix.

# host_size_problem [MEMINFO_FILE] [CPUS] [DISK_PATH]: prints what this host lacks
# and returns 1, or prints nothing and returns 0. Memory is MemTotal, free disk is
# what df reports under DISK_PATH (default /var/lib, else /), CPUs the online
# cores (os.cpu_count() in the hub), as the hub measures.
host_size_problem() {
    local meminfo="${1:-/proc/meminfo}" cpus="${2:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 0)}" disk_path="${3:-/var/lib}"
    local memory_kib free_kib gib=$((1024 * 1024)) problems=()
    [[ -d "$disk_path" ]] || disk_path=/
    memory_kib="$(awk '$1 == "MemTotal:" { print $2; exit }' "$meminfo" 2>/dev/null)"
    free_kib="$(df -Pk "$disk_path" 2>/dev/null | awk 'NR == 2 { print $4 }')"
    [[ "$cpus" =~ ^[0-9]+$ ]] || cpus=0
    [[ "$memory_kib" =~ ^[0-9]+$ ]] || memory_kib=0
    [[ "$free_kib" =~ ^[0-9]+$ ]] || free_kib=0
    (( cpus >= ${MINIMUM_CPUS:-0} )) || problems+=("$cpus CPU cores (minimum ${MINIMUM_CPUS})")
    (( memory_kib >= ${MINIMUM_MEMORY_GIB:-0} * gib )) ||
        problems+=("$((memory_kib / gib)) GiB of memory (minimum ${MINIMUM_MEMORY_GIB} GiB)")
    (( free_kib >= ${MINIMUM_FREE_DISK_GIB:-0} * gib )) ||
        problems+=("$((free_kib / gib)) GiB free under $disk_path (minimum ${MINIMUM_FREE_DISK_GIB} GiB)")
    if (( ${#problems[@]} == 0 )); then
        return 0
    fi
    local joined
    joined="$(printf '%s, ' "${problems[@]}")"
    printf 'This host is below the minimum size: %s' "${joined%, }"
    return 1
}
