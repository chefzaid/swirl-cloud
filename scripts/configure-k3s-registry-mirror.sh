#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLATFORM_CONFIG="$SCRIPT_DIR/../config/platform.env"
if [[ -r "$PLATFORM_CONFIG" ]]; then
    # shellcheck source=../config/platform.env
    source "$PLATFORM_CONFIG"
fi

PLATFORM_DOMAIN="${PLATFORM_DOMAIN:-${DEFAULT_PLATFORM_DOMAIN:-}}"
REGISTRY_HOST="${K3S_REGISTRY_HOST:-${DEFAULT_K3S_REGISTRY_HOST:-${PLATFORM_DOMAIN:+registry.$PLATFORM_DOMAIN}}}"
REGISTRY_ENDPOINT="${K3S_REGISTRY_ENDPOINT:-${DEFAULT_K3S_REGISTRY_ENDPOINT:-http://10.43.255.251:5050}}"
REGISTRY_CONFIG="${K3S_REGISTRY_CONFIG:-/etc/rancher/k3s/registries.yaml}"
# Dropping each layer's compressed copy after unpacking roughly halves image
# storage; nodes then cannot serve or export layers, which K3s does not need.
DISCARD_UNPACKED_LAYERS="${K3S_DISCARD_UNPACKED_LAYERS:-true}"
CONTAINERD_DROPIN="${K3S_CONTAINERD_DROPIN:-/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d/20-swirl-cloud-images.toml}"
sudo_command=()

info() { printf '[INFO] %s\n' "$*"; }
error() { printf '[ERROR] %s\n' "$*" >&2; exit 1; }

case "$DISCARD_UNPACKED_LAYERS" in
    true|false) ;;
    *) error "K3S_DISCARD_UNPACKED_LAYERS must be true or false" ;;
esac
[[ -n "$REGISTRY_HOST" ]] || error "Set PLATFORM_DOMAIN or K3S_REGISTRY_HOST."

if [[ $EUID -ne 0 ]]; then
    command -v sudo >/dev/null 2>&1 || error "sudo is required when not running as root"
    sudo_command=(sudo)
fi

temporary_files=()
cleanup() {
    if (( ${#temporary_files[@]} )); then
        rm -f -- "${temporary_files[@]}"
    fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

install_content() {
    local mode="$1" destination="$2" content="$3" tmp
    tmp="$(mktemp)"
    temporary_files+=("$tmp")
    chmod 0600 "$tmp"
    printf '%s\n' "$content" > "$tmp"
    "${sudo_command[@]}" install -o root -g root -m "$mode" "$tmp" "$destination"
    rm -f -- "$tmp"
}

registry_dir="${REGISTRY_CONFIG%/*}"
"${sudo_command[@]}" install -d -o root -g root -m 0755 "$registry_dir"
changed=false

if ! "${sudo_command[@]}" test -f "$REGISTRY_CONFIG"; then
    install_content 0600 "$REGISTRY_CONFIG" "$(printf 'mirrors:\n  "%s":\n    endpoint:\n      - "%s"' "$REGISTRY_HOST" "$REGISTRY_ENDPOINT")"
    changed=true
elif ! "${sudo_command[@]}" awk -v quoted="\"$REGISTRY_HOST\":" -v plain="$REGISTRY_HOST:" '
        # The host must be a key under the top-level mirrors mapping; the same name
        # under configs (TLS or credentials) is not a mirror.
        /^[^[:space:]#]/ { in_mirrors = ($0 ~ /^mirrors:[[:space:]]*$/) }
        in_mirrors && /^[[:space:]]/ && ($1 == quoted || $1 == plain) { found = 1 }
        END { exit(found ? 0 : 1) }
      ' "$REGISTRY_CONFIG"; then
    "${sudo_command[@]}" grep -Eq '^mirrors:[[:space:]]*$' "$REGISTRY_CONFIG" || \
        error "$REGISTRY_CONFIG exists without a top-level mirrors mapping"
    temporary_config="$(mktemp)"
    temporary_files+=("$temporary_config")
    "${sudo_command[@]}" awk \
        -v registry_host="$REGISTRY_HOST" \
        -v registry_endpoint="$REGISTRY_ENDPOINT" '
          { print }
          !inserted && /^mirrors:[[:space:]]*$/ {
            printf "  \"%s\":\n    endpoint:\n      - \"%s\"\n", registry_host, registry_endpoint
            inserted = 1
          }
        ' "$REGISTRY_CONFIG" > "$temporary_config"
    "${sudo_command[@]}" install -o root -g root -m 0600 "$temporary_config" "$REGISTRY_CONFIG"
    rm -f -- "$temporary_config"
    changed=true
fi

# K3s imports config-v3.toml.d/*.toml into its generated containerd config.
images_config="$(printf "version = 3\n\n[plugins.'io.containerd.cri.v1.images']\n  discard_unpacked_layers = %s\n" "$DISCARD_UNPACKED_LAYERS")"
if [[ "$("${sudo_command[@]}" cat "$CONTAINERD_DROPIN" 2>/dev/null)" != "$images_config" ]]; then
    "${sudo_command[@]}" install -d -o root -g root -m 0755 "${CONTAINERD_DROPIN%/*}"
    install_content 0644 "$CONTAINERD_DROPIN" "$images_config"
    changed=true
fi

if [[ "$changed" == "true" ]]; then
    for service_name in k3s k3s-agent; do
        if "${sudo_command[@]}" systemctl is-active --quiet "$service_name" 2>/dev/null; then
            info "Restarting $service_name to load the $REGISTRY_HOST mirror and image settings"
            "${sudo_command[@]}" systemctl restart "$service_name"
            if [[ "$service_name" == "k3s" ]] && command -v kubectl >/dev/null 2>&1; then
                for attempt in $(seq 1 30); do
                    if kubectl get --raw=/readyz >/dev/null 2>&1; then
                        break
                    fi
                    (( attempt < 30 )) || error "Kubernetes did not become ready after restarting k3s"
                    sleep 2
                done
            fi
            break
        fi
    done
    info "Configured the K3s mirror for $REGISTRY_HOST"
else
    info "The K3s mirror is already configured for $REGISTRY_HOST"
fi
