#!/usr/bin/env bash
# Export an encrypted recovery kit: everything needed to rebuild the platform
# when this host is gone. Store the kit and its passphrase offline (password
# manager, encrypted USB), never on this host.
#
#   scripts/export-recovery-kit.sh [--output FILE] [--separate-archives]
#   scripts/export-recovery-kit.sh --verify FILE
#
# The kit holds the Vault unseal key and root token, the K3s server token and
# encryption configuration, and the off-node backup credentials (restic password,
# S3 keys) when configured. With --separate-archives, later nightly archives omit
# the Vault keys while they still match this kit; a rotated key is archived again.
set -Eeuo pipefail
set +x
umask 077

STATE_DIR="${SWIRL_CLOUD_STATE_DIR:-/var/lib/swirl-cloud}"
BACKUP_ENV="${SWIRL_CLOUD_BACKUP_ENV:-/etc/swirl-cloud/backup.env}"
K3S_DATA_DIR="${K3S_DATA_DIR:-/var/lib/rancher/k3s}"
MANIFEST="$STATE_DIR/recovery-kit.json"
SOURCES=(
    "$STATE_DIR/vault-unseal-key"
    "$STATE_DIR/vault-bootstrap-token"
    "$K3S_DATA_DIR/server/token"
    "$K3S_DATA_DIR/server/cred/encryption-config.json"
    "$K3S_DATA_DIR/server/cred/encryption-state.json"
    "$BACKUP_ENV"
)
ITERATIONS=600000
error() { echo "[ERROR] $*" >&2; exit 1; }
info() { echo "[INFO]  $*" >&2; }

usage() { sed -n '6,13s/^# \{0,1\}//p' "${BASH_SOURCE[0]}"; }

output="$HOME/swirl-cloud-recovery-kit-$(date -u +%Y%m%dT%H%M%SZ).enc"
mode="export"
separate=false
while (( $# > 0 )); do
    case "$1" in
        --output) output="${2:?--output needs a path}"; shift ;;
        --separate-archives) separate=true ;;
        --verify) mode=verify; output="${2:?--verify needs a kit file}"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 1 ;;
    esac
    shift
done
[[ $EUID -ne 0 ]] || error "Run as the installing user; sudo is used for the root-only files."
command -v openssl >/dev/null || error "openssl is required."
command -v python3 >/dev/null || error "python3 is required."
[[ -t 0 ]] || error "The passphrase is read from the terminal."

workdir="$(mktemp -d)"
cleanup() { rm -rf -- "$workdir"; passphrase=""; confirmation=""; }
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

read_passphrase() {
    IFS= read -rsp "$1: " passphrase </dev/tty
    printf '\n' >&2
}

# Fingerprints of the current key files, as JSON; values never leave root files.
fingerprints() {
    local file
    for file in "${SOURCES[@]}"; do
        if sudo test -f "$file"; then
            printf '%s %s\n' "$(sudo sha256sum "$file" | cut -d' ' -f1)" "$file"
        fi
    done | jq -Rn '[inputs | split(" ") | {(.[1]): .[0]}] | add // {}'
}

# Encrypt-then-MAC authentication (PBKDF2-HMAC-SHA256 + HMAC-SHA256 over the ciphertext).
# Reads the passphrase strictly from stdin so it never appears in process arguments.
compute_mac() {
    local ciphertext="$1"
    printf '%s' "$passphrase" | python3 -c '
import hashlib, hmac, sys
from pathlib import Path
pw = sys.stdin.buffer.read()
data = Path(sys.argv[1]).read_bytes()
salt = data[:16]
key = hashlib.pbkdf2_hmac("sha256", pw, b"swirl-cloud-recovery-kit-mac-v1:" + salt, int(sys.argv[2]))
print(hmac.new(key, data, hashlib.sha256).hexdigest())
' "$ciphertext" "$ITERATIONS"
}

verify_mac() {
    local ciphertext="$1" mac_file="$2" expected actual
    expected="$(tr -d '[:space:]' < "$mac_file")"
    actual="$(compute_mac "$ciphertext")"
    python3 -c 'import hmac, sys; sys.exit(0 if hmac.compare_digest(sys.argv[1], sys.argv[2]) else 1)' \
        "$expected" "$actual"
}

if [[ "$mode" == verify ]]; then
    [[ ! -L "$output" && -f "$output" && -r "$output" ]] || error "Cannot read regular file $output"
    [[ ! -L "${output}.mac" ]] || error "Refusing symlinked MAC file: ${output}.mac"
    read_passphrase "Recovery kit passphrase"
    if [[ -r "${output}.mac" ]]; then
        verify_mac "$output" "${output}.mac" || error "Wrong passphrase or tampered kit (HMAC verification failed)."
    else
        info "No companion ${output}.mac file found; verifying legacy unauthenticated kit."
    fi
    # A wrong passphrase can pass the padding check, so also require a readable tar.
    if ! printf '%s' "$passphrase" | openssl enc -d -aes-256-cbc -pbkdf2 -iter "$ITERATIONS" -pass stdin \
            -in "$output" -out "$workdir/kit.tar" 2>/dev/null || ! tar -tf "$workdir/kit.tar" >/dev/null 2>&1; then
        error "Wrong passphrase or damaged kit."
    fi
    tar -C "$workdir" -xf "$workdir/kit.tar" kit/fingerprints.json
    current="$(fingerprints)"
    if jq -e --argjson current "$current" '. == $current' "$workdir/kit/fingerprints.json" >/dev/null; then
        info "The kit opens and matches every current key file."
    else
        jq -r --argjson current "$current" 'to_entries[] | select($current[.key] != .value) | "  differs: \(.key)"' \
            "$workdir/kit/fingerprints.json" >&2
        error "The kit is readable but no longer matches the current keys; export a new one."
    fi
    exit 0
fi

[[ ! -L "$(dirname "$output")" ]] || error "Refusing symlinked output directory: $(dirname "$output")"
[[ ! -e "$output" && ! -L "$output" ]] || error "$output exists or is a symlink; choose a new --output path."
[[ ! -e "${output}.mac" && ! -L "${output}.mac" ]] || error "${output}.mac exists or is a symlink; choose a new --output path."
sudo test -f "$STATE_DIR/vault-unseal-key" || error "No Vault unseal key on this host; run this on the control plane that holds it."
mkdir -m 700 "$workdir/kit"
for file in "${SOURCES[@]}"; do
    sudo test -f "$file" || continue
    # The copy goes to the invoking user's private work directory, not root's.
    # shellcheck disable=SC2024
    sudo cat -- "$file" > "$workdir/kit/$(basename "$file")"
done
fingerprints > "$workdir/kit/fingerprints.json"
cat > "$workdir/kit/README.txt" <<EOF
Swirl Cloud recovery kit, exported $(date -u +%Y-%m-%dT%H:%M:%SZ) from $(hostname -s).

vault-unseal-key, vault-bootstrap-token   Vault unseal key and root token
token, encryption-*.json                  K3s server token and secrets-encryption state
backup.env                                restic password and S3 credentials (when configured)

Decrypt:  openssl enc -d -aes-256-cbc -pbkdf2 -iter $ITERATIONS -in KIT -out kit.tar
Restore the K3s files with the nightly archive (see its RESTORE.txt), place the
Vault files in /var/lib/swirl-cloud (root, mode 600), and use backup.env to read
the off-node restic repository. See docs/security.md (Recovery kit).
EOF
tar -C "$workdir" -cf "$workdir/kit.tar" kit

read_passphrase "New recovery kit passphrase (16+ characters)"
(( ${#passphrase} >= 16 )) || error "Use a passphrase of at least 16 characters."
confirmation="$passphrase"
read_passphrase "Confirm the passphrase"
[[ "$passphrase" == "$confirmation" ]] || error "The passphrases do not match."
printf '%s' "$passphrase" | openssl enc -aes-256-cbc -pbkdf2 -iter "$ITERATIONS" -salt -pass stdin \
    -in "$workdir/kit.tar" -out "$output"
chmod 600 "$output"
compute_mac "$output" > "${output}.mac"
chmod 600 "${output}.mac"
# Prove the kit authenticates and decrypts before anyone relies on it.
verify_mac "$output" "${output}.mac" || { rm -f -- "$output" "${output}.mac"; error "The written kit failed MAC verification; nothing was exported."; }
printf '%s' "$passphrase" | openssl enc -d -aes-256-cbc -pbkdf2 -iter "$ITERATIONS" -pass stdin -in "$output" |
    cmp -s - "$workdir/kit.tar" || { rm -f -- "$output" "${output}.mac"; error "The written kit did not decrypt; nothing was exported."; }

jq -n --arg exported "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --argjson separate "$separate" \
    --argjson files "$(cat "$workdir/kit/fingerprints.json")" \
    '{exported: $exported, separateArchives: $separate, fingerprints: $files}' > "$workdir/manifest.json"
sudo install -o root -g root -m 0600 "$workdir/manifest.json" "$MANIFEST"
info "Recovery kit written and verified: $output (authenticated by ${output}.mac)"
info "Move both files and the passphrase off this host now, then check with: $0 --verify FILE"
if [[ "$separate" == true ]]; then
    info "Nightly archives will omit the Vault keys while they match this kit."
fi
# The portal's first steps drop the recovery kit now, not at the daily refresh.
if systemctl cat swirl-cloud-first-steps.service >/dev/null 2>&1; then
    sudo systemctl start --no-block swirl-cloud-first-steps.service ||
        info "The portal's first steps refresh at the next daily run (swirl-cloud-first-steps.timer)."
fi
