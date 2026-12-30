#!/usr/bin/env bash
# Copy Vault recovery files to verified control planes only.
set -euo pipefail
set +x
umask 077
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_DIR="${VAULT_STATE_DIR:-/var/lib/swirl-cloud}"
error() { echo "[ERROR] $*" >&2; exit 1; }

check_secret_file() {
  local file="$1"
  if sudo test -L "$file" || ! sudo test -s "$file" || \
    [[ "$(sudo stat -c '%u:%g:%a' "$file")" != 0:0:600 ]]; then
    error "Recovery files must be nonempty, root-owned regular files with mode 0600"
  fi
  sudo test -f "$file" || error "Recovery material must be a regular file"
}

receive_material() {
  local name="$1" address="$2" nodes key token temporary file
  (( EUID == 0 )) || error "Recovery receiver must run as root"
  [[ "$STATE_DIR" == /var/lib/swirl-cloud ]] || error "Receiver uses the standard root-only recovery directory"
  [[ -d /var/lib/rancher/k3s/server && -r /etc/rancher/k3s/k3s.yaml ]] || error "Receiver is not a K3s server"
  nodes="$(KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl get node "$name" -o json)"
  jq -e --arg ip "$address" '((.metadata.labels | has("node-role.kubernetes.io/control-plane")) or
    (.metadata.labels | has("node-role.kubernetes.io/master"))) and
    any(.status.addresses[]?; .type == "InternalIP" and .address == $ip)' <<< "$nodes" >/dev/null || \
    error "Receiver does not match the verified control-plane inventory"
  ip -j address show | jq -e --arg ip "$address" 'any(.[].addr_info[]?; .local == $ip)' >/dev/null || \
    error "Verified control-plane address does not belong to this host"
  [[ ! -L "$STATE_DIR" ]] || error "Recovery directory must not be a symlink"
  install -d -o root -g root -m 0700 "$STATE_DIR"
  exec 9> "$STATE_DIR/vault-recovery.lock"
  flock -x 9
  if ! IFS= read -r key || ! IFS= read -r token; then error "Incomplete recovery input"; fi
  [[ -n "$key" && -n "$token" ]] || error "Empty recovery input"
  temporary="$(mktemp -d "$STATE_DIR/.vault-recovery.XXXXXX")"
  trap 'rm -rf -- "${temporary:-}"' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  printf '%s' "$key" > "$temporary/vault-unseal-key"
  printf '%s' "$token" > "$temporary/vault-bootstrap-token"
  unset key token
  # Check both before writing either. Different existing material is never
  # replaced: it may belong to another Vault cluster.
  for file in vault-unseal-key vault-bootstrap-token; do
    if [[ -e "$STATE_DIR/$file" || -L "$STATE_DIR/$file" ]]; then
      check_secret_file "$STATE_DIR/$file"
      cmp -s "$temporary/$file" "$STATE_DIR/$file" || error "Existing recovery material differs; refusing to overwrite it"
    fi
  done
  for file in vault-unseal-key vault-bootstrap-token; do
    install -o root -g root -m 0600 "$temporary/$file" "$temporary/$file.ready"
    mv -f "$temporary/$file.ready" "$STATE_DIR/$file"
  done
  install -o root -g root -m 0750 "$SCRIPT_DIR/vault-unseal.sh" /usr/local/sbin/swirl-cloud-vault-unseal
  install -o root -g root -m 0644 "$SCRIPT_DIR/swirl-cloud-vault-unseal.service" /etc/systemd/system/swirl-cloud-vault-unseal.service
  install -o root -g root -m 0644 "$SCRIPT_DIR/swirl-cloud-vault-unseal.timer" /etc/systemd/system/swirl-cloud-vault-unseal.timer
  systemctl daemon-reload
  systemctl enable --now swirl-cloud-vault-unseal.timer >/dev/null
  rm -rf -- "$temporary"
  trap - EXIT HUP INT TERM
}

main() {
  # Only the authenticated SSH sender below passes the receiver flags.
  if [[ "${1:-}" == --receive-stdin ]]; then
    [[ $# == 3 ]] || error "Receiver needs node name and private address"
    receive_material "$2" "$3"
    return
  fi
  # shellcheck source=lib/network.sh
  source "$SCRIPT_DIR/lib/network.sh"
  # shellcheck source=lib/control-plane-access.sh
  source "$SCRIPT_DIR/lib/control-plane-access.sh"
  local cidr="${K3S_NODE_NETWORK_CIDR:-}" source_ip="${K3S_PRIVATE_ADDRESS:-}" all=false option
  local account="${K3S_NODE_SSH_USER:-${USER:-}}" port="${K3S_NODE_SSH_PORT:-22}" identity="${K3S_NODE_SSH_IDENTITY_FILE:-}"
  local nodes addresses name address recorded_user invalid
  while (( $# )); do
    case "$1" in
      --all-control-planes) all=true ;;
      --node-network-cidr|--control-plane-ip|--ssh-user|--ssh-port|--identity-file)
        option="$1"; shift; (( $# )) || error "Missing value for $option"
        case "$option" in
          --node-network-cidr) cidr="$1" ;; --control-plane-ip) source_ip="$1" ;;
          --ssh-user) account="$1" ;; --ssh-port) port="$1" ;; --identity-file) identity="$1" ;;
        esac ;;
      -h|--help)
        echo 'Usage: sync-vault-recovery.sh --all-control-planes --node-network-cidr CIDR --control-plane-ip LOCAL_IP [--ssh-user USER] [--ssh-port PORT] [--identity-file FILE]'
        echo 'Run on a registered control plane after configuring Vault. Copies root-only recovery files and installs the unseal timer on verified control planes; workers are excluded.'
        return ;;
      *) error "Unknown option: $1" ;;
    esac
    shift
  done
  [[ "$all" == true ]] || error "Explicit --all-control-planes selection is required"
  [[ "$port" =~ ^[0-9]+$ && "$port" -ge 1 && "$port" -le 65535 ]] || error "Invalid SSH port"
  [[ -z "$identity" || -f "$identity" ]] || error "SSH identity file does not exist"
  nodes="$(kubectl get nodes -o json)"
  addresses="$(control_plane_private_ips "$nodes" "$cidr")" || error "Control-plane addresses must belong to the trusted private node network"
  control_plane_address_member "$addresses" "$source_ip" || error "Source must be a registered control plane"
  [[ -n "$(interface_owning_ip "$source_ip")" ]] || error "Source private address must belong to this host"
  for name in vault-unseal-key vault-bootstrap-token; do check_secret_file "$STATE_DIR/$name"; done
  SSH_OPTIONS=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -p "$port")
  SCP_OPTIONS=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -P "$port")
  if [[ -n "$identity" ]]; then SSH_OPTIONS+=(-i "$identity"); SCP_OPTIONS+=(-i "$identity"); fi
  # Every control plane's SSH account is checked before the first one changes.
  invalid="$(control_plane_invalid_account "$nodes" "$source_ip" "$account")" || error "Invalid control-plane SSH account for $invalid"
  # Globals, so the EXIT trap still sees them after main returns.
  remote_dir=""; target=""
  trap _cleanup_remote_staging EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  while IFS=$'\t' read -r name address recorded_user; do
    [[ -n "$name" && "$address" != "$source_ip" ]] || continue
    _sync_vault_recovery_target "$name" "$address" "$recorded_user" "$addresses" "$account" "$source_ip" "$port"
  done < <(jq -r '.items[] |
    select((.metadata.labels | has("node-role.kubernetes.io/control-plane")) or
           (.metadata.labels | has("node-role.kubernetes.io/master"))) |
    [.metadata.name, ([.status.addresses[] | select(.type == "InternalIP") | .address][0]),
     (.metadata.annotations["node.swirl-cloud.io/ssh-user"] // "-")] | @tsv' <<< "$nodes")
  trap - EXIT HUP INT TERM
}

_cleanup_remote_staging() {
  if [[ "$remote_dir" =~ ^/tmp/swirl-cloud-vault-recovery\.[A-Za-z0-9_-]+$ && -n "$target" ]]; then
    ssh -n "${SSH_OPTIONS[@]}" "$target" "rm -rf -- $(printf '%q' "$remote_dir")" >/dev/null 2>&1 || true
  fi
}

# Defined after main() so control_plane_invalid_account remains ordered ahead of target mutations.
_sync_vault_recovery_target() {
  local name="$1" address="$2" recorded_user="$3" addresses="$4" account="$5" source_ip="$6" port="$7"
  local target_user connection actual_source actual_target actual_port command quoted
  control_plane_address_member "$addresses" "$address" || error "Target is not a verified control plane"
  target_user="$account"; [[ "$recorded_user" == - ]] || target_user="$recorded_user"
  [[ "$target_user" =~ ^[A-Za-z_][A-Za-z0-9_.-]*\$?$ ]] || error "Invalid control-plane SSH account"
  target="$target_user@$address"
  connection="$(ssh -n "${SSH_OPTIONS[@]}" "$target" 'sudo -n true && printf "%s" "$SSH_CONNECTION"')"
  read -r actual_source _ actual_target actual_port <<< "$connection"
  [[ "$actual_source" == "$source_ip" && "$actual_target" == "$address" && "$actual_port" == "$port" ]] || error "Private SSH source or destination verification failed"
  remote_dir="$(ssh -n "${SSH_OPTIONS[@]}" "$target" 'mktemp -d /tmp/swirl-cloud-vault-recovery.XXXXXX')"
  [[ "$remote_dir" =~ ^/tmp/swirl-cloud-vault-recovery\.[A-Za-z0-9_-]+$ ]] || error "Invalid remote staging directory"
  # SCP copies only scripts and units; recovery values go over stdin and are
  # never staged on the target.
  scp "${SCP_OPTIONS[@]}" "$SCRIPT_DIR/sync-vault-recovery.sh" "$SCRIPT_DIR/vault-unseal.sh" \
    "$SCRIPT_DIR/../config/host/swirl-cloud-vault-unseal.service" "$SCRIPT_DIR/../config/host/swirl-cloud-vault-unseal.timer" \
    "$target:$remote_dir/"
  printf -v command 'sudo -n bash %q --receive-stdin' "$remote_dir/sync-vault-recovery.sh"
  for quoted in "$name" "$address"; do printf -v quoted ' %q' "$quoted"; command+="$quoted"; done
  { sudo jq -j -Rs 'sub("\n+$"; "")' "$STATE_DIR/vault-unseal-key"; printf '\n';
    sudo jq -j -Rs 'sub("\n+$"; "")' "$STATE_DIR/vault-bootstrap-token"; printf '\n'; } |
    ssh "${SSH_OPTIONS[@]}" "$target" "$command"
  _cleanup_remote_staging; remote_dir=""
  echo "[INFO] Vault recovery files and unseal timer installed on $name"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
