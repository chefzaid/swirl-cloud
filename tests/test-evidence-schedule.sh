#!/usr/bin/env bash
# Guard the monthly signed evidence pack without a cluster. Vault is a stub that
# keeps fields in files and checks the bootstrap token; ssh-keygen and ssh-agent
# are real. The setup stores a new ed25519 key in Vault once, never replaces it
# without --rotate-key, leaves no private key on disk and keeps every public key
# in allowed_signers. The runner loads the key into an agent only, signs a pack
# that the real verifier accepts, and records the run in node-exporter metrics;
# a missing key or token fails the run and keeps the last success.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
BIN="$STATE/bin" VAULT="$STATE/vault" EVIDENCE="$STATE/evidence" METRICS="$STATE/metrics"
mkdir -p "$BIN" "$VAULT" "$STATE/tmp" "$STATE/lib" "$STATE/sbin" "$STATE/units"
printf 'root-token\n' > "$STATE/token"

# kubectl: one unsealed Vault pod; `vault kv get|put` on files under $VAULT.
cat > "$BIN/kubectl" <<'EOF'
#!/usr/bin/env bash
args=" $* "
if [[ "$args" == *" get pods "* ]]; then
  printf '{"items":[{"metadata":{"name":"vault-0","ownerReferences":[{"kind":"StatefulSet","name":"vault"}]},'
  printf '"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}}]}\n'
  exit 0
fi
[[ "$args" == *" exec "* ]] || { echo "unexpected kubectl $*" >&2; exit 1; }
if [[ "$args" == *" vault status "* ]]; then echo '{"initialized":true,"sealed":false,"is_self":true}'; exit 0; fi
while (( $# )) && [[ "$1" != sh ]]; do shift; done
shift 3   # sh -ceu SCRIPT
[[ "${1:-}" == sh ]] && shift
IFS= read -r token
[[ "$token" == root-token ]] || { echo 'permission denied' >&2; exit 2; }
# The runner passes "PATH FIELD"; the setup passes a vault command line.
if [[ "${1:-}" != kv ]]; then set -- kv get "-field=$2" "$1"; fi
case "$2" in
  get)
    field="${3#-field=}" path="$4"
    [[ "$path" == secret/platform/evidence-signing ]] || { echo "wrong path $path" >&2; exit 1; }
    [[ -f "$VAULT/$field" ]] || { echo 'No value found' >&2; exit 2; }
    cat "$VAULT/$field" ;;
  put)
    shift 2
    if [[ "$1" == -cas=0 ]]; then
      shift
      [[ ! -f "$VAULT/public_key" ]] || { echo 'check-and-set parameter did not match' >&2; exit 2; }
    fi
    [[ "$1" == secret/platform/evidence-signing ]] || { echo "wrong path $1" >&2; exit 1; }
    shift
    for pair in "$@"; do
      if [[ "${pair#*=}" == - ]]; then cat > "$VAULT/${pair%%=*}"; else printf '%s\n' "${pair#*=}" > "$VAULT/${pair%%=*}"; fi
    done
    echo "$(( $(cat "$VAULT/version" 2>/dev/null || echo 0) + 1 ))" > "$VAULT/version" ;;
esac
EOF
for command in systemctl journalctl; do printf '#!/usr/bin/env bash\necho "%s $*" >> "%s"\n' "$command" "$STATE/systemd.log" > "$BIN/$command"; done
# The runners record their output as the test user; production runs them as root.
printf '#!/usr/bin/env bash\nexec "$@"\n' > "$BIN/sudo"
export SWIRL_PLATFORM_FILES="$STATE/platform-files" SWIRL_PLATFORM_FILES_LIB="$ROOT/scripts/lib/platform-files.sh"
export SWIRL_EVIDENCE_TSA_ENV="$STATE/etc/evidence-tsa.env"
recorded() { awk -F '\t' -v path="$1" '$5 == path {print $1}' "$SWIRL_PLATFORM_FILES" 2>/dev/null; }
chmod +x "$BIN"/*
export VAULT TMPDIR="$STATE/tmp"
# Split so the repository's credential scan does not take the marker for a key.
KEY_MARKER='-----BEGIN OPENSSH '"PRIVATE KEY-----"
private_keys_on_disk() { grep -rlx -e "$KEY_MARKER" "$STATE" --exclude-dir=vault 2>/dev/null; true; }
configure() {
  env PATH="$BIN:$PATH" SWIRL_LIB_DIR="$STATE/lib" SWIRL_SBIN_DIR="$STATE/sbin" SWIRL_UNIT_DIR="$STATE/units" \
    SWIRL_EVIDENCE_DIR="$EVIDENCE" SWIRL_AUDIT_SEALS="$STATE/seals" SWIRL_METRICS_DIR="$METRICS" SWIRL_VAULT_TOKEN_FILE="$STATE/token" \
    "${as_root[@]}" bash "$ROOT/scripts/configure-evidence-schedule.sh" "$@"
}
as_root=()
if (( EUID != 0 )); then
  unshare -r true 2>/dev/null || { printf '[SKIP] Evidence schedule: needs root or user namespaces\n'; exit 0; }
  as_root=(unshare -r)
fi

# First setup: a new key in Vault, its public half in allowed_signers, the units installed.
output="$(configure)" || fail 'The setup fails'
grep -Fq 'Stored a new evidence signing key' <<< "$output" || fail "No key was generated: $output"
grep -q 'BEGIN OPENSSH PRIVATE KEY' "$VAULT/private_key" || fail 'Vault holds no private key'
first_key="$(< "$VAULT/public_key")"
[[ "$first_key" == ssh-ed25519\ * ]] || fail "Not an ed25519 key: $first_key"
[[ -z "$(private_keys_on_disk)" ]] || fail "A private key is left on disk: $(private_keys_on_disk)"
[[ -z "$(find /dev/shm /run -maxdepth 1 -name 'swirl-cloud-evidence-key.*' 2>/dev/null)" ]] || fail 'The key scratch directory is left behind'
grep -Fqx "evidence namespaces=\"swirl-cloud-evidence,swirl-cloud-audit-seal\" $first_key" "$EVIDENCE/allowed_signers" || \
  fail 'allowed_signers lacks the key for packs and seals'
[[ "$(stat -c %a "$EVIDENCE")" == 700 ]] || fail 'The evidence directory is readable by others'
[[ -x "$STATE/sbin/swirl-cloud-evidence-pack" && -f "$STATE/units/swirl-cloud-evidence-pack.timer" ]] || fail 'The runner or timer is not installed'
[[ -f "$STATE/lib/source/scripts/compliance-report.py" && -s "$STATE/lib/source/REVISION" && ! -e "$STATE/lib/source/.git" ]] || \
  fail 'The source snapshot is incomplete'
grep -Fq 'enable --now swirl-cloud-evidence-pack.timer swirl-cloud-audit-seal.timer' "$STATE/systemd.log" || fail 'The timers are not enabled'
[[ -x "$STATE/sbin/swirl-cloud-audit-seal" && -f "$STATE/units/swirl-cloud-audit-seal.timer" ]] || fail 'The audit seal is not installed'
# What the setup installed is recorded for AIDE's weekly report.
[[ "$(recorded "$STATE/lib/source/scripts/compliance-report.py")" == file ]] || fail 'The source snapshot is not recorded'
[[ "$(recorded "$STATE/sbin/swirl-cloud-audit-seal")" == file && "$(recorded "$STATE/lib/platform-files.sh")" == file ]] ||
    fail 'The runners and their library are not recorded'
grep -Fq "$first_key" <<< "$output" || fail 'The public key is not shown for auditors'

# A rerun keeps the key; --rotate-key replaces it and keeps the old public key.
configure > /dev/null || fail 'A rerun fails'
[[ "$(< "$VAULT/public_key")" == "$first_key" && "$(< "$VAULT/version")" == 1 ]] || fail 'A rerun replaced the key'
configure --rotate-key > /dev/null || fail 'Rotation fails'
second_key="$(< "$VAULT/public_key")"
[[ "$second_key" != "$first_key" && "$(< "$VAULT/version")" == 2 ]] || fail 'Rotation kept the old key'
[[ "$(grep -c '^evidence ' "$EVIDENCE/allowed_signers")" == 2 ]] || fail 'Rotation dropped the old public key'
[[ -z "$(private_keys_on_disk)" ]] || fail 'Rotation left a private key on disk'

# The runner, with a stand-in for compliance-report.py that signs as the real
# one does (ssh-keygen -Y sign -f PUBLIC_KEY) and hands --verify to the real one.
SOURCE="$STATE/source"
mkdir -p "$SOURCE/scripts/lib"
ln -s "$ROOT/scripts/lib/timestamp.py" "$SOURCE/scripts/lib/timestamp.py"
cat > "$SOURCE/scripts/compliance-report.py" <<EOF
import os, subprocess, sys, tarfile, tempfile, time
from pathlib import Path
args = sys.argv[1:]
if "--verify" in args:
    os.execv(sys.executable, [sys.executable, "$ROOT/scripts/compliance-report.py"] + args)
key = Path(args[args.index("--sign-key") + 1])
out = Path(args[args.index("--output-dir") + 1])
assert args[args.index("--history-hours") + 1] == "720", args
import datetime
first = datetime.date.today().replace(day=1)
previous = (first - datetime.timedelta(days=1)).replace(day=1)
assert args[args.index("--change-log-since") + 1] == previous.isoformat(), args
assert "--secure-defaults" in args, args
assert os.environ.get("SSH_AUTH_SOCK"), "no agent"
leaked = [str(p) for p in key.parent.rglob("*") if p.is_file() and b"PRIVATE KEY" in p.read_bytes()]
assert not leaked, leaked
with tempfile.TemporaryDirectory() as d:
    base = Path(d) / "swirl-cloud-evidence-test"
    base.mkdir()
    (base / "report.json").write_text("{}")
    import hashlib
    (base / "SHA256SUMS").write_text(hashlib.sha256(b"{}").hexdigest() + "  report.json\n")
    subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", "swirl-cloud-evidence", str(base / "SHA256SUMS")],
                   check=True, stdin=subprocess.DEVNULL)
    with tarfile.open(out / f"swirl-cloud-evidence-{time.time_ns()}.tar.gz", "w:gz") as archive:
        archive.add(base, base.name)
print("{}")
EOF
run() {
  env PATH="$BIN:$PATH" SWIRL_EVIDENCE_SOURCE="$SOURCE" SWIRL_EVIDENCE_DIR="$EVIDENCE" SWIRL_METRICS_DIR="$METRICS" \
    SWIRL_VAULT_TOKEN_FILE="$STATE/token" SWIRL_VAULT_LIB="$ROOT/scripts/lib/vault-access.sh" \
    bash "$ROOT/scripts/evidence-pack-monthly.sh"
}
metric() { awk -v name="$1" '$1 == name {print $2}' "$METRICS/swirl_cloud_evidence_pack.prom"; }

output="$(run)" || fail 'A monthly run fails'
pack="$(find "$EVIDENCE" -name '*.tar.gz' | head -1)"
[[ -n "$pack" ]] || fail 'No pack was written'
grep -Fq "Signed evidence pack: $pack" <<< "$output" || fail "The run does not name its pack: $output"
python3 "$ROOT/scripts/compliance-report.py" --verify "$pack" --allowed-signers "$EVIDENCE/allowed_signers" --signer evidence \
  | grep -q 'Good "swirl-cloud-evidence" signature' || fail 'The pack signature does not verify'
[[ "$(metric swirl_cloud_evidence_pack_last_run_exit_code)" == 0 ]] || fail 'The run is not recorded as a success'
first_success="$(metric swirl_cloud_evidence_pack_last_success_timestamp_seconds)"
[[ -n "$first_success" ]] || fail 'No success timestamp'
[[ -z "$(find "$STATE/tmp" -mindepth 1 -maxdepth 1)" ]] || fail 'The run leaves its work directory behind'
pgrep -f "ssh-agent -s -a $STATE/tmp" >/dev/null && fail 'The ssh-agent outlives the run'
if command -v promtool >/dev/null 2>&1; then
  promtool check metrics < "$METRICS/swirl_cloud_evidence_pack.prom" || fail 'The metrics are not valid exposition format'
fi

# A wrong token, a missing key or a pack that does not verify fails and keeps the last success.
sleep 1
printf 'stale-token\n' > "$STATE/token"
if run 2>/dev/null; then fail 'A run with a wrong token succeeds'; fi
[[ "$(metric swirl_cloud_evidence_pack_last_run_exit_code)" != 0 ]] || fail 'A failed run is recorded as a success'
[[ "$(metric swirl_cloud_evidence_pack_last_success_timestamp_seconds)" == "$first_success" ]] || fail 'A failed run moves the last success'
printf 'root-token\n' > "$STATE/token"
mv "$VAULT/private_key" "$STATE/held"
if run 2>/dev/null; then fail 'A run without the private key succeeds'; fi
mv "$STATE/held" "$VAULT/private_key"
cp "$EVIDENCE/allowed_signers" "$STATE/signers"
sed -i '$d' "$EVIDENCE/allowed_signers"
if run 2>/dev/null; then fail 'A pack signed by an unlisted key passes'; fi
cp "$STATE/signers" "$EVIDENCE/allowed_signers"
rm -f "$STATE/token"
if run 2>/dev/null; then fail 'A run without the bootstrap token succeeds'; fi
[[ "$(metric swirl_cloud_evidence_pack_last_success_timestamp_seconds)" == "$first_success" ]] || fail 'Failures moved the last success'

# A key listed before the audit seals existed (packs only) is upgraded to verify seals too.
printf 'root-token\n' > "$STATE/token"
sed -i 's/^evidence namespaces="swirl-cloud-evidence,swirl-cloud-audit-seal" /evidence namespaces="swirl-cloud-evidence" /' "$EVIDENCE/allowed_signers"
configure > /dev/null || fail 'A rerun after the seals were added fails'
grep -q '^evidence namespaces="swirl-cloud-evidence" ' "$EVIDENCE/allowed_signers" && fail 'An old allowed_signers line was not upgraded'
[[ "$(grep -c '^evidence namespaces="swirl-cloud-evidence,swirl-cloud-audit-seal" ' "$EVIDENCE/allowed_signers")" == 2 ]] || \
  fail "The upgrade lost or duplicated a key: $(cat "$EVIDENCE/allowed_signers")"

# The nightly audit seal: the real seal code (with an empty Elasticsearch) signs
# through the agent, and the real verifier checks the chain with allowed_signers.
cat > "$SOURCE/scripts/audit-seal.py" <<EOF
import importlib.util, os, sys
from pathlib import Path
args = sys.argv[1:]
if args[0] in ("verify", "stamp"):
    os.execv(sys.executable, [sys.executable, "$ROOT/scripts/audit-seal.py"] + args)
spec = importlib.util.spec_from_file_location("seal", "$ROOT/scripts/audit-seal.py")
seal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(seal)
assert os.environ.get("SSH_AUTH_SOCK"), "no agent"
key, out = Path(args[args.index("--sign-key") + 1]), Path(args[args.index("--output-dir") + 1])
def request(method, path, body=None):
    return {"id": "pit"} if "_pit" in path and method == "POST" else {"hits": {"hits": []}} if path == "/_search" else {}
stamper = None
if "--tsa-url" in args:
    url, ca = args[args.index("--tsa-url") + 1], args[args.index("--tsa-ca") + 1]
    stamper = lambda path: seal.timestamp.stamp(path, url, ca)
for day in seal.pending_days(out):
    seal.seal(day, out, key, request=request, stamper=stamper)
EOF
seal_run() {
  env PATH="$BIN:$PATH" SWIRL_EVIDENCE_SOURCE="$SOURCE" SWIRL_EVIDENCE_DIR="$EVIDENCE" SWIRL_METRICS_DIR="$METRICS" \
    SWIRL_AUDIT_SEALS="$STATE/seals" SWIRL_VAULT_TOKEN_FILE="$STATE/token" SWIRL_VAULT_LIB="$ROOT/scripts/lib/vault-access.sh" \
    bash "$ROOT/scripts/audit-seal-daily.sh"
}
seal_metric() { awk -v name="$1" '$1 == name {print $2}' "$METRICS/swirl_cloud_audit_seal.prom"; }
seal_run > /dev/null || fail 'A nightly seal fails'
sealed="$(find "$STATE/seals" -mindepth 1 -maxdepth 1 -type d -name '20*' | head -1)"
[[ "$(recorded "$sealed/MANIFEST.json")" == file ]] || fail 'A verified seal is not recorded'
# The audit-logging check reads what the last sealed day holds, per source.
{ grep -q '^swirl_cloud_audit_seal_day_documents{source="identity"} 0$' "$METRICS/swirl_cloud_audit_seal_day.prom" &&
  grep -q '^swirl_cloud_audit_seal_day_timestamp_seconds [0-9]' "$METRICS/swirl_cloud_audit_seal_day.prom"; } ||
  fail "The sealed day's records are not exported: $(cat "$METRICS/swirl_cloud_audit_seal_day.prom" 2>&1)"
[[ -s "$sealed/MANIFEST.json.sig" ]] || fail 'The seal is not signed'
python3 "$ROOT/scripts/audit-seal.py" verify --output-dir "$STATE/seals" --allowed-signers "$EVIDENCE/allowed_signers" | grep -q 'intact and signed' || \
  fail 'The seal does not verify with allowed_signers'
[[ "$(seal_metric swirl_cloud_audit_seal_last_run_exit_code)" == 0 && -n "$(seal_metric swirl_cloud_audit_seal_last_success_timestamp_seconds)" ]] || \
  fail 'The seal run is not recorded as a success'
[[ -z "$(private_keys_on_disk)" ]] || fail 'The seal run left a private key on disk'
pgrep -f "ssh-agent -s -a $STATE/tmp" >/dev/null && fail 'The seal ssh-agent outlives the run'
# With an outside time-stamping authority (a local one over HTTP here), the setup
# keeps it, and the seal and the pack each carry a token that verifies.
python3 "$ROOT/tests/tsa_fixture.py" "$STATE/tsa" "$STATE/tsa.port" & tsa_pid=$!
trap 'kill "$tsa_pid" 2>/dev/null || :; rm -rf "$STATE"' EXIT
for _ in $(seq 100); do [[ -s "$STATE/tsa.port" ]] && break; sleep 0.1; done
[[ -s "$STATE/tsa.port" ]] || fail 'The local TSA did not start'
if configure --tsa-url "http://127.0.0.1:$(< "$STATE/tsa.port")/tsa" > /dev/null 2>&1; then fail '--tsa-url without --tsa-ca is accepted'; fi
configure --tsa-url "http://127.0.0.1:$(< "$STATE/tsa.port")/tsa" --tsa-ca "$STATE/tsa/ca.pem" > /dev/null || fail 'The TSA setup fails'
{ grep -q '^EVIDENCE_TSA_URL=http://127.0.0.1:' "$SWIRL_EVIDENCE_TSA_ENV" && cmp -s "$STATE/tsa/ca.pem" "$STATE/etc/evidence-tsa-ca.pem"; } ||
  fail 'The TSA setting is not kept'
{ configure > /dev/null && [[ -s "$SWIRL_EVIDENCE_TSA_ENV" ]]; } || fail 'A rerun without TSA options drops the TSA'
rm -rf "${STATE:?}/seals/"20*
seal_run > /dev/null || fail 'A time-stamped seal run fails'
sealed="$(find "$STATE/seals" -mindepth 1 -maxdepth 1 -type d -name '20*' | head -1)"
python3 "$ROOT/scripts/lib/timestamp.py" verify "$sealed/MANIFEST.json" --tsa-ca "$STATE/tsa/ca.pem" > /dev/null ||
  fail 'The seal carries no token that verifies'
run > /dev/null || fail 'A time-stamped pack run fails'
pack="$(find "$EVIDENCE" -maxdepth 1 -name '*.tar.gz' -newer "$sealed/MANIFEST.json" | sort | tail -1)"
python3 "$ROOT/scripts/lib/timestamp.py" verify "$pack" --tsa-ca "$STATE/tsa/ca.pem" > /dev/null || fail 'The pack carries no token that verifies'
# An authority that does not answer fails the pack run, so its alert fires.
kill "$tsa_pid"; wait "$tsa_pid" 2>/dev/null || true
if run > /dev/null 2>&1; then fail 'A pack run passes without its token'; fi
{ configure --no-tsa > /dev/null && [[ ! -e "$SWIRL_EVIDENCE_TSA_ENV" && ! -e "$STATE/etc/evidence-tsa-ca.pem" ]]; } || fail '--no-tsa keeps the TSA'
seal_run > /dev/null || fail 'A seal run after --no-tsa fails'
seal_success="$(seal_metric swirl_cloud_audit_seal_last_success_timestamp_seconds)"
# A changed seal fails the run's own check and keeps the last success.
sleep 1
chmod u+w "$sealed" "$sealed"/*; echo tampered >> "$sealed/identity.ndjson.gz"
if seal_run >/dev/null 2>&1; then fail 'A tampered chain passes the nightly check'; fi
[[ "$(seal_metric swirl_cloud_audit_seal_last_run_exit_code)" != 0 ]] || fail 'A failed seal run is recorded as a success'
[[ "$(seal_metric swirl_cloud_audit_seal_last_success_timestamp_seconds)" == "$seal_success" ]] || fail 'A failed seal run moves the last success'

# The timer runs monthly, catches up after downtime, and the service may write only its outputs.
timer="$ROOT/config/host/swirl-cloud-evidence-pack.timer" service="$ROOT/config/host/swirl-cloud-evidence-pack.service"
grep -Fqx 'OnCalendar=*-*-01 04:30:00 UTC' "$timer" || fail 'The pack is not monthly'
grep -Fqx 'Persistent=true' "$timer" || fail 'A missed month is not caught up'
grep -Fqx 'ProtectSystem=strict' "$service" || fail 'The service may write the whole system'
grep -Fqx 'ReadWritePaths=/var/lib/swirl-cloud/evidence /var/lib/node_exporter/textfile_collector -/var/lib/swirl-cloud/platform-files.d' "$service" || \
  fail 'The service writes more than the evidence, its metrics and the platform files record'
grep -Fq 'secret/data/platform' "$ROOT/scripts/configure-vault.sh" && fail 'External Secrets may read the signing key'

printf '[PASS] Evidence pack schedule\n'
