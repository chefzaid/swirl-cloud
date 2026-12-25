# shellcheck shell=bash
# The K3s install script of one release, checked before it runs. It comes from
# the release's Git tag, which never changes, never from get.k3s.io (always the
# newest script), and must match the checksum pinned beside the version in
# config/platform.env (DEFAULT_K3S_INSTALL_SCRIPT_SHA256). Another version needs
# its own checksum in K3S_INSTALL_SCRIPT_SHA256. The script then checks the K3s
# binary it downloads against that release's checksum list.

# The script's address for VERSION (v1.36.6+k3s1); "+" is escaped in the path.
k3s_installer_url() {
    printf 'https://raw.githubusercontent.com/k3s-io/k3s/%s/install.sh' "${1//+/%2B}"
}

# The expected SHA-256 of VERSION's script, or nothing when none is known.
k3s_installer_checksum() {
    local version="$1"
    if [[ -n "${K3S_INSTALL_SCRIPT_SHA256:-}" ]]; then
        printf '%s' "$K3S_INSTALL_SCRIPT_SHA256"
    elif [[ "$version" == "${DEFAULT_K3S_INSTALL_VERSION:-}" ]]; then
        printf '%s' "${DEFAULT_K3S_INSTALL_SCRIPT_SHA256:-}"
    fi
}

# Succeeds when VERSION is an exact K3s release with a known script checksum;
# otherwise prints why. Run it before changing the host.
k3s_installer_ready() {
    local version="$1"
    if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+\+k3s[0-9]+$ ]]; then
        printf '[ERROR] The K3s version must be an exact release such as v1.36.6+k3s1, not "%s".\n' "$version" >&2
        return 1
    fi
    if [[ ! "$(k3s_installer_checksum "$version")" =~ ^[0-9a-f]{64}$ ]]; then
        printf '[ERROR] No checksum is pinned for the K3s %s install script: set K3S_INSTALL_SCRIPT_SHA256 to the sha256sum of %s after reviewing it.\n' \
            "$version" "$(k3s_installer_url "$version")" >&2
        return 1
    fi
}

# Downloads VERSION's script to DESTINATION and keeps it only if it matches.
fetch_k3s_installer() {
    local version="$1" destination="$2"
    k3s_installer_ready "$version" || return 1
    if [[ -L "$destination" ]]; then
        printf '[ERROR] Refusing to write K3s installer through symlink: %s\n' "$destination" >&2
        return 1
    fi
    if ! curl --fail --location --silent --show-error \
        --proto '=https' --tlsv1.2 --retry 3 --retry-all-errors \
        --connect-timeout 15 --max-time 180 \
        --output "$destination" "$(k3s_installer_url "$version")"; then
        rm -f -- "$destination"
        return 1
    fi
    if ! printf '%s  %s\n' "$(k3s_installer_checksum "$version")" "$destination" | sha256sum --check --status; then
        rm -f -- "$destination"
        printf '[ERROR] The K3s %s install script does not match its pinned checksum; refusing to run it.\n' "$version" >&2
        return 1
    fi
    chmod 700 "$destination"
}
