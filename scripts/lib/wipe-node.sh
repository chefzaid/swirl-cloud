#!/usr/bin/env bash
# Erase Swirl Cloud from one node: platform timers, K3s and every platform
# volume, key, credential and setting. Run by scripts/wipe-installation.py on
# each node (workers first, this control plane last), as root.
#
#   wipe-node.sh --role control-plane|worker [--root DIR]
#
# Owner's decision (2026-11-29): the host baseline stays (UFW, Fail2ban,
# CrowdSec, auditd, AIDE, Lynis and its timer, Tailscale, SSH), and off-node
# backups are not touched. --root runs against a copy of a filesystem (tests).
#
# Prints one JSON object per line for the erasure record:
#   {"item": PATH-or-UNIT, "kind": ..., "result": "removed"|"absent"|"failed", "bytes": N}
set -uo pipefail
umask 077

ROLE=""
ROOT=""
while (( $# )); do
  case "$1" in
    --role)
      (( $# >= 2 )) || { echo '--role control-plane|worker is required' >&2; exit 2; }
      ROLE="$2"; shift 2 ;;
    --root)
      (( $# >= 2 )) || { echo '--root needs a directory other than /' >&2; exit 2; }
      ROOT="$2"
      while [[ "$ROOT" == */ ]]; do ROOT="${ROOT%/}"; done
      # A copy of a filesystem only: an empty or "/" root would wipe this host.
      [[ -n "$ROOT" && -d "$ROOT" ]] || { echo '--root needs a directory other than /' >&2; exit 2; }
      shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ "$ROLE" == control-plane || "$ROLE" == worker ]] || { echo '--role control-plane|worker is required' >&2; exit 2; }
if [[ -z "$ROOT" && $EUID -ne 0 ]]; then echo 'wipe-node.sh must run as root' >&2; exit 2; fi

# Platform units and the programs they run. The Lynis schedule is part of the
# host baseline and stays.
PLATFORM_UNITS=(
  swirl-cloud-k3s-backup swirl-cloud-k3s-backup-verify swirl-cloud-postgres-dump
  swirl-cloud-vault-unseal swirl-cloud-evidence-pack swirl-cloud-audit-seal
  swirl-cloud-first-steps swirl-cloud-etcd-defrag swirl-cloud-game-day
  swirl-cloud-registry-probe
)
# Platform state. K3s' own uninstaller removes its data first; these catch
# what it leaves and what the platform added beside it.
PLATFORM_PATHS=(
  /var/lib/longhorn                 # Longhorn replicas: every platform and application volume
  /var/lib/rancher                  # K3s datastore, local volumes, images
  /etc/rancher                      # K3s configuration, tokens, kubeconfig
  /var/lib/kubelet
  /var/lib/cni /etc/cni /opt/cni
  /var/log/kubernetes               # API audit log
  /var/log/pods /var/log/containers
  /var/lib/swirl-cloud              # Vault unseal key and bootstrap token, recovery state, evidence packs
  /etc/swirl-cloud                  # installer settings, off-node backup credentials
  /var/backups/swirl-cloud          # on-node backups (off-node copies stay)
  /usr/local/lib/swirl-cloud        # timer helpers, the evidence source snapshot, the first-steps copy
  /root/.kube
)

json_string() { python3 -c 'import json, sys; print(json.dumps(sys.argv[1]))' "$1"; }
record() {
  printf '{"item":%s,"kind":"%s","result":"%s","bytes":%s}\n' "$(json_string "$1")" "$2" "$3" "${4:-0}"
}
size_of() { du -sb --one-file-system "$1" 2>/dev/null | awk '{print $1; exit}'; }
failures=0

remove_path() {
  local path="$1" kind="$2" target="$ROOT$1" bytes
  if [[ ! -e "$target" && ! -L "$target" ]]; then record "$path" "$kind" absent; return; fi
  bytes="$(size_of "$target")"
  # Longhorn and kubelet may leave mounts below their directories.
  if command -v findmnt >/dev/null 2>&1 && [[ -z "$ROOT" ]]; then
    findmnt -rn -o TARGET | awk -v p="$target/" 'index($0 "/", p) == 1' | sort -r | while IFS= read -r mount; do
      umount -l -- "$mount" 2>/dev/null || true
    done
  fi
  if [[ ! -L "$target" ]] && command -v mountpoint >/dev/null 2>&1 && mountpoint -q -- "$target"; then
    # A dedicated disk mounted here (Longhorn's usually): erase what it holds
    # and keep the mount point.
    find "$target" -mindepth 1 -maxdepth 1 -exec rm -rf --one-file-system -- {} + 2>/dev/null
    if [[ -z "$(find "$target" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]]; then
      record "$path" "$kind" removed "${bytes:-0}"
    else
      record "$path" "$kind" failed "${bytes:-0}"
      failures=$((failures + 1))
    fi
  elif rm -rf --one-file-system -- "$target" 2>/dev/null && [[ ! -e "$target" && ! -L "$target" ]]; then
    record "$path" "$kind" removed "${bytes:-0}"
  else
    record "$path" "$kind" failed "${bytes:-0}"
    failures=$((failures + 1))
  fi
}

systemctl_quiet() { [[ -n "$ROOT" ]] && return 0; systemctl "$@" >/dev/null 2>&1 || true; }

# 1. Platform timers first, so none starts against a half-removed cluster.
for unit in "${PLATFORM_UNITS[@]}"; do
  systemctl_quiet disable --now "$unit.timer" "$unit.service"
  remove_path "/etc/systemd/system/$unit.timer" unit
  remove_path "/etc/systemd/system/$unit.service" unit
  remove_path "/etc/systemd/system/$unit.service.d" unit
  remove_path "/usr/local/sbin/$unit" program
done
systemctl_quiet daemon-reload

# 2. K3s, with its own uninstaller (it stops every container and removes its
# network interfaces and data).
uninstaller=/usr/local/bin/k3s-uninstall.sh
[[ "$ROLE" == control-plane ]] || uninstaller=/usr/local/bin/k3s-agent-uninstall.sh
ran_uninstaller=false
for candidate in "$uninstaller" /usr/local/bin/k3s-uninstall.sh /usr/local/bin/k3s-agent-uninstall.sh; do
  [[ -x "$ROOT$candidate" ]] || continue
  ran_uninstaller=true
  if "$ROOT$candidate" >/dev/null 2>&1; then
    record "$candidate" k3s removed
  else
    record "$candidate" k3s failed
    failures=$((failures + 1))
  fi
  break
done
[[ "$ran_uninstaller" == true ]] || record k3s k3s absent

# 3. Everything the platform stored on the node.
for path in "${PLATFORM_PATHS[@]}"; do
  remove_path "$path" data
done
for program in k3s kubectl crictl ctr k3s-killall.sh k3s-uninstall.sh k3s-agent-uninstall.sh; do
  remove_path "/usr/local/bin/$program" program
done

(( failures == 0 ))
