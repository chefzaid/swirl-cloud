#!/bin/bash
# Sign an evidence pack every month on the control plane (TODO §36).
#
#   scripts/configure-evidence-schedule.sh [--rotate-key] [--run-now] [--tsa-url URL --tsa-ca PEM | --no-tsa]
#
# Creates the signing key in Vault at secret/platform/evidence-signing when it
# is missing (owner's decision, 2026-11-29: the key lives in Vault, so the timer
# signs without a key file on disk). The path sits outside infra/ and apps/, so
# External Secrets cannot read it; only the bootstrap token can. The key is
# generated in memory-backed storage, written to Vault and erased.
#
# Installs a snapshot of this checkout under /usr/local/lib/swirl-cloud/source,
# the runners /usr/local/sbin/swirl-cloud-evidence-pack (monthly evidence pack) and
# /usr/local/sbin/swirl-cloud-audit-seal (daily audit seal) and their timers,
# and keeps every public key that ever signed in
# /var/lib/swirl-cloud/evidence/allowed_signers, so packs signed before a
# rotation still verify. Packs stay in /var/lib/swirl-cloud/evidence, which the
# host backup copies off the node.
#
# --tsa-url and --tsa-ca name an RFC 3161 time-stamping authority outside the
# platform and its certificate authority: each nightly seal and monthly pack then
# carries a token proving when it existed (TODO §65). Only SHA-256 digests are
# sent. The setting is kept in /etc/swirl-cloud/evidence-tsa.env for later runs;
# --no-tsa removes it.
set -euo pipefail

usage() { sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; }
ROTATE=false
RUN_NOW=false
TSA_URL="" TSA_CA_SOURCE="" NO_TSA=false
original_arguments=("$@")
while (( $# )); do
  case "$1" in
    --rotate-key) ROTATE=true ;;
    --run-now) RUN_NOW=true ;;
    --tsa-url) shift; TSA_URL="${1:-}" ;;
    --tsa-ca) shift; TSA_CA_SOURCE="${1:-}" ;;
    --no-tsa) NO_TSA=true ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done
set -- "${original_arguments[@]}"
# Checked before any change: a TSA needs its authority, reached over HTTPS or HTTP
# (tokens are signed, so the transport need not be trusted).
if [[ -n "$TSA_URL$TSA_CA_SOURCE" ]]; then
  [[ "$NO_TSA" != true ]] || { echo "--no-tsa cannot be combined with --tsa-url or --tsa-ca." >&2; exit 2; }
  [[ "$TSA_URL" =~ ^https?://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/%-]*)?$ ]] || { echo "--tsa-url must be an http(s) URL." >&2; exit 2; }
  if [[ ! -r "$TSA_CA_SOURCE" ]] || ! grep -q 'BEGIN CERTIFICATE' "$TSA_CA_SOURCE"; then
    echo "--tsa-ca must be the authority's certificate in PEM." >&2
    exit 2
  fi
  TSA_CA_SOURCE="$(cd "$(dirname "$TSA_CA_SOURCE")" && pwd)/$(basename "$TSA_CA_SOURCE")"
fi

if [[ $EUID -ne 0 ]]; then
  command -v sudo >/dev/null 2>&1 || { echo "sudo is required to configure the evidence pack schedule." >&2; exit 1; }
  exec sudo -- "$0" "$@"
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB_DIR="${SWIRL_LIB_DIR:-/usr/local/lib/swirl-cloud}"
SBIN_DIR="${SWIRL_SBIN_DIR:-/usr/local/sbin}"
UNIT_DIR="${SWIRL_UNIT_DIR:-/etc/systemd/system}"
EVIDENCE_DIR="${SWIRL_EVIDENCE_DIR:-/var/lib/swirl-cloud/evidence}"
SEALS_DIR="${SWIRL_AUDIT_SEALS:-/var/lib/swirl-cloud/audit-seals}"
METRICS_DIR="${SWIRL_METRICS_DIR:-/var/lib/node_exporter/textfile_collector}"
TOKEN_FILE="${SWIRL_VAULT_TOKEN_FILE:-/var/lib/swirl-cloud/vault-bootstrap-token}"
TSA_ENV="${SWIRL_EVIDENCE_TSA_ENV:-/etc/swirl-cloud/evidence-tsa.env}"
TSA_CA="$(dirname "$TSA_ENV")/evidence-tsa-ca.pem"
KEY_PATH=secret/platform/evidence-signing
NAMESPACE=swirl-cloud-evidence
export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"

fail() { echo "ERROR: $*" >&2; exit 1; }
for command in systemctl kubectl jq ssh-keygen ssh-agent ssh-add python3 tar; do
  command -v "$command" >/dev/null 2>&1 || fail "$command is required to configure the evidence pack schedule."
done
python3 -c 'import yaml' 2>/dev/null || fail 'python3-yaml is required by compliance-report.py.'
[[ -s "$TOKEN_FILE" ]] || fail "the Vault bootstrap token is missing from $TOKEN_FILE"

# shellcheck source=scripts/lib/vault-access.sh
source "$REPO_ROOT/scripts/lib/vault-access.sh"
# shellcheck source=scripts/lib/platform-files.sh
source "$REPO_ROOT/scripts/lib/platform-files.sh"
vault_pod="$(vault_runtime_pod infra)" || fail 'Vault is not reachable or is sealed.'

# Runs a vault command in the pod: the token is the first line of stdin, and
# whatever follows stays on stdin for the command (a value given as "-").
vault_exec() {
  kubectl exec -i -n infra "$vault_pod" -- sh -ceu '
    IFS= read -r VAULT_TOKEN
    export VAULT_TOKEN VAULT_ADDR=http://127.0.0.1:8200
    exec vault "$@"
  ' sh "$@"
}

current_public_key() {
  printf '%s\n' "$(< "$TOKEN_FILE")" | vault_exec kv get -field=public_key "$KEY_PATH" 2>/dev/null || true
}

scratch_root=/dev/shm
[[ -d "$scratch_root" && -w "$scratch_root" ]] || scratch_root=/run
key_dir="$(mktemp -d "$scratch_root/swirl-cloud-evidence-key.XXXXXX")"
trap 'rm -rf -- "$key_dir"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

public_key="$(current_public_key)"
if [[ -z "$public_key" || "$ROTATE" == true ]]; then
  ssh-keygen -q -t ed25519 -N '' -C "evidence@$(hostname -f 2>/dev/null || hostname)" -f "$key_dir/evidence"
  generated_public_key="$(< "$key_dir/evidence.pub")"
  # -cas=0 refuses to replace a key another run created meanwhile; a rotation
  # writes a new version on purpose.
  cas=(-cas=0)
  [[ "$ROTATE" != true || -z "$public_key" ]] || cas=()
  { printf '%s\n' "$(< "$TOKEN_FILE")"; cat "$key_dir/evidence"; } |
    vault_exec kv put "${cas[@]}" "$KEY_PATH" public_key="$generated_public_key" private_key=- >/dev/null ||
    fail "could not store the signing key at Vault $KEY_PATH"
  rm -rf -- "$key_dir"
  public_key="$(current_public_key)"
  [[ "$public_key" == "$generated_public_key" ]] || fail "Vault $KEY_PATH does not hold the key just generated"
  echo "Stored a new evidence signing key at Vault $KEY_PATH."
fi
[[ "$public_key" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+ ]] || fail "the public key at Vault $KEY_PATH is not an ed25519 key"

install -d -o root -g root -m 0700 "$EVIDENCE_DIR"
install -d -o root -g root -m 0700 "$SEALS_DIR"
install -d -o root -g root -m 0755 "$METRICS_DIR"
# The key signs evidence packs and the nightly audit seals, each in its own
# ssh-keygen namespace; a key listed for one namespace cannot verify the other.
NAMESPACES="$NAMESPACE,swirl-cloud-audit-seal"
signer_line="evidence namespaces=\"$NAMESPACES\" $public_key"
touch "$EVIDENCE_DIR/allowed_signers"
# Keys listed before the seals existed (evidence packs only) verify seals too.
sed -i "s/^evidence namespaces=\"$NAMESPACE\" /evidence namespaces=\"$NAMESPACES\" /" "$EVIDENCE_DIR/allowed_signers"
grep -Fqx -- "$signer_line" "$EVIDENCE_DIR/allowed_signers" || printf '%s\n' "$signer_line" >> "$EVIDENCE_DIR/allowed_signers"
chmod 0644 "$EVIDENCE_DIR/allowed_signers"

# A snapshot of this checkout, so the timer does not depend on where it lives.
install -d -o root -g root -m 0755 "$LIB_DIR"
snapshot="$(mktemp -d "$LIB_DIR/.source.XXXXXX")"
if git -C "$REPO_ROOT" rev-parse --git-dir >/dev/null 2>&1; then
  git -C "$REPO_ROOT" archive --format=tar HEAD | tar -x -C "$snapshot"
  git -C "$REPO_ROOT" describe --always --dirty > "$snapshot/REVISION"
else
  tar -C "$REPO_ROOT" --exclude=.git -cf - . | tar -x -C "$snapshot"
  [[ -s "$snapshot/REVISION" ]] || echo unknown > "$snapshot/REVISION"
fi
chmod -R go-w "$snapshot"
chmod 0755 "$snapshot"
rm -rf -- "$LIB_DIR/source.previous"
[[ ! -d "$LIB_DIR/source" ]] || mv "$LIB_DIR/source" "$LIB_DIR/source.previous"
mv "$snapshot" "$LIB_DIR/source"
rm -rf -- "$LIB_DIR/source.previous"

install -o root -g root -m 0644 "$REPO_ROOT/scripts/lib/vault-access.sh" "$LIB_DIR/vault-access.sh"
install -o root -g root -m 0644 "$REPO_ROOT/scripts/lib/platform-files.sh" "$LIB_DIR/platform-files.sh"
install -o root -g root -m 0644 "$REPO_ROOT/scripts/lib/evidence-runner.sh" "$LIB_DIR/evidence-runner.sh"
install -o root -g root -m 0750 "$REPO_ROOT/scripts/evidence-pack-monthly.sh" "$SBIN_DIR/swirl-cloud-evidence-pack"
install -o root -g root -m 0750 "$REPO_ROOT/scripts/audit-seal-daily.sh" "$SBIN_DIR/swirl-cloud-audit-seal"
for unit in swirl-cloud-evidence-pack.service swirl-cloud-evidence-pack.timer swirl-cloud-audit-seal.service swirl-cloud-audit-seal.timer; do
  install -o root -g root -m 0644 "$REPO_ROOT/config/host/$unit" "$UNIT_DIR/$unit"
done
if [[ -n "$TSA_URL" ]]; then
  install -d -o root -g root -m 0755 "$(dirname "$TSA_ENV")"
  install -o root -g root -m 0644 "$TSA_CA_SOURCE" "$TSA_CA"
  printf 'EVIDENCE_TSA_URL=%q\nEVIDENCE_TSA_CA=%q\n' "$TSA_URL" "$TSA_CA" > "$TSA_ENV.partial"
  chmod 0644 "$TSA_ENV.partial"
  mv -f "$TSA_ENV.partial" "$TSA_ENV"
  echo "Seals and packs are time-stamped by $TSA_URL."
elif [[ "$NO_TSA" == true ]]; then
  rm -f -- "$TSA_ENV" "$TSA_CA"
  echo "Seals and packs are no longer time-stamped by an outside authority."
fi
systemctl daemon-reload
systemctl enable --now swirl-cloud-evidence-pack.timer swirl-cloud-audit-seal.timer >/dev/null
# For AIDE's weekly report: what this setup installed is the platform's own.
record_platform_tree "$LIB_DIR/source"
record_platform_files "$LIB_DIR" "$LIB_DIR/vault-access.sh" "$LIB_DIR/platform-files.sh" "$LIB_DIR/evidence-runner.sh" "$EVIDENCE_DIR" \
  "$EVIDENCE_DIR/allowed_signers" "$SEALS_DIR" "$SBIN_DIR/swirl-cloud-evidence-pack" "$SBIN_DIR/swirl-cloud-audit-seal" \
  "$UNIT_DIR"/swirl-cloud-{evidence-pack,audit-seal}.{service,timer} \
  "$UNIT_DIR"/timers.target.wants/swirl-cloud-{evidence-pack,audit-seal}.timer "$TSA_ENV" "$TSA_CA"

echo "Monthly evidence packs: $EVIDENCE_DIR (timer swirl-cloud-evidence-pack.timer)."
echo "Daily audit seals: $SEALS_DIR (timer swirl-cloud-audit-seal.timer)."
echo "Public key for auditors (give them $EVIDENCE_DIR/allowed_signers):"
echo "  $public_key"
if [[ "$RUN_NOW" == true ]]; then
  systemctl start swirl-cloud-evidence-pack.service
  journalctl -u swirl-cloud-evidence-pack.service -n 3 --no-pager -o cat || true
fi
