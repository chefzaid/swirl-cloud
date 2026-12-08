#!/bin/bash
# Guards for restoring one PostgreSQL database (scripts/restore-database.sh and
# scripts/lib/pg-dump-section.awk): the section of one database is cut from a
# pg_dumpall script, table rows untouched even when they look like headers, under
# every awk the hosts may have; it is renamed for a sandbox restore; a database
# the dump lacks or a dump cut short is refused. The script, run as root against
# stubbed kubectl, restores beside the live database by default, and in place
# only after renaming the live one, which it never drops.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SECTION="$ROOT/scripts/lib/pg-dump-section.awk"
STATE="$(mktemp -d)"
trap 'rm -rf "$STATE"' EXIT
fail() { echo "[FAIL] $*" >&2; exit 1; }

cat > "$STATE/dump.sql" <<'EOF'
--
-- PostgreSQL database cluster dump
--
DROP DATABASE IF EXISTS shop;
DROP DATABASE IF EXISTS crm;
--
-- Database "shop" dump
--
\restrict KEY1
CREATE DATABASE shop WITH TEMPLATE = template0 ENCODING = 'UTF8';
ALTER DATABASE shop OWNER TO shop;
\unrestrict KEY1
\connect shop
\restrict KEY2
CREATE TABLE public.notes (body text);
COPY public.notes (body) FROM stdin;
CREATE DATABASE shop WITH nothing
-- Database "crm" dump
\connect shop
\.
GRANT CONNECT ON DATABASE shop TO shop;
ALTER DATABASE shopping SET x = 1;
COMMENT ON DATABASE "shop" IS 'main';
-- PostgreSQL database dump complete
\unrestrict KEY2
--
-- Database "crm" dump
--
CREATE DATABASE crm;
\connect -reuse-previous=on "dbname='crm'"
--
-- PostgreSQL database cluster dump complete
--
EOF

implementations=(awk)
command -v mawk >/dev/null && implementations+=(mawk)
command -v gawk >/dev/null && implementations+=(gawk)
command -v busybox >/dev/null && busybox awk 'BEGIN {}' 2>/dev/null && implementations+=("busybox awk")
for implementation in "${implementations[@]}"; do
  read -ra run <<< "$implementation"
  out="$("${run[@]}" -v database=shop -v rename=shop_restored_1 -f "$SECTION" "$STATE/dump.sql")" || fail "$implementation: shop is not cut"
  [[ "$(head -n 1 <<< "$out")" == '-- Database "shop" dump' ]] || fail "$implementation: the section does not start at its header"
  grep -qx "CREATE DATABASE shop_restored_1 WITH TEMPLATE = template0 ENCODING = 'UTF8';" <<< "$out" || fail "$implementation: CREATE is not renamed"
  grep -qx 'ALTER DATABASE shop_restored_1 OWNER TO shop;' <<< "$out" || fail "$implementation: the owner is not renamed"
  grep -qx '\\connect shop_restored_1' <<< "$out" || fail "$implementation: \\connect is not renamed"
  grep -qx 'GRANT CONNECT ON DATABASE shop_restored_1 TO shop;' <<< "$out" || fail "$implementation: GRANT is not renamed"
  grep -qx "COMMENT ON DATABASE shop_restored_1 IS 'main';" <<< "$out" || fail "$implementation: a quoted name is not renamed"
  grep -qx 'ALTER DATABASE shopping SET x = 1;' <<< "$out" || fail "$implementation: another database was renamed"
  # Rows are data: header-like and statement-like rows stay as they are.
  grep -qx 'CREATE DATABASE shop WITH nothing' <<< "$out" || fail "$implementation: a row was rewritten"
  grep -qx '\\connect shop' <<< "$out" || fail "$implementation: a row was rewritten"
  ! grep -q '^CREATE DATABASE crm' <<< "$out" || fail "$implementation: the next database leaked in"
  out="$("${run[@]}" -v database=crm -v rename=crm_x -f "$SECTION" "$STATE/dump.sql")" || fail "$implementation: crm is not cut"
  if [[ "$(grep -c . <<< "$out")" -gt 5 ]] || ! grep -qx 'CREATE DATABASE crm_x;' <<< "$out"; then
    fail "$implementation: a header inside rows was taken for crm's section: $out"
  fi
  grep -qx "\\\\connect -reuse-previous=on \"dbname='crm_x'\"" <<< "$out" || fail "$implementation: a quoted \\connect is not renamed"
  # The databases a dump holds, row text and blank lines aside.
  [[ "$(sed 's/^--$/--\n/' "$STATE/dump.sql" | "${run[@]}" -v list=1 -f "$SECTION" | tr '\n' ' ')" == "shop crm " ]] || \
    fail "$implementation: the dump's databases are misread"
  status=0; "${run[@]}" -v database=missing -f "$SECTION" "$STATE/dump.sql" >/dev/null || status=$?
  [[ "$status" == 3 ]] || fail "$implementation: a missing database exits $status, not 3"
  status=0; head -n 20 "$STATE/dump.sql" | "${run[@]}" -v database=shop -f "$SECTION" >/dev/null || status=$?
  [[ "$status" == 4 ]] || fail "$implementation: a dump cut short exits $status, not 4"
  status=0; "${run[@]}" -v 'database=shop;drop' -f "$SECTION" "$STATE/dump.sql" >/dev/null 2>&1 || status=$?
  [[ "$status" == 2 ]] || fail "$implementation: an unsafe name exits $status, not 2"
done

if [[ "$EUID" -ne 0 ]]; then
  echo "[PASS] One database's section is cut and renamed ($(IFS=,; echo "${implementations[*]}")); the script's run needs root, as on a node"
  exit 0
fi

# The script against a local dump and a kubectl that records every SQL session.
BIN="$STATE/bin"
mkdir -p "$BIN" "$STATE/k3s/postgres"
# A large section after shop's, so the dump is still being written when shop's
# reader stops: gzip then meets a closed pipe.
{ sed '/^-- PostgreSQL database cluster dump complete$/,$d' "$STATE/dump.sql"
  echo 'COPY public.rows (n) FROM stdin;'; seq 1 400000; echo '\.'
  printf -- '--\n-- PostgreSQL database cluster dump complete\n--\n'; } | gzip -c > "$STATE/k3s/postgres/postgresql-20261207T201500Z.sql.gz"
cat > "$BIN/kubectl" <<'STUB'
#!/bin/bash
case "$*" in
  "-n infra get service postgres -o json") echo '{"spec":{"selector":{"app":"postgres"}}}' ;;
  *"get secret postgres-secret"*POSTGRES_USER*) printf 'YWRtaW4=' ;;
  *"get secret postgres-secret"*POSTGRES_PASSWORD*) printf 'c2VjcmV0' ;;
  "exec -i -n infra deployment/postgres -c postgres -- sh -ceu"*)
    n=$(( $(cat "$STATE/sessions" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$STATE/sessions"
    cat > "$STATE/session-$n"
    # Live databases: shop exists, nothing restored yet; every database has 3 tables.
    if grep -q "SELECT 1 FROM pg_database WHERE datname = 'shop';" "$STATE/session-$n"; then echo 1; fi
    if grep -q 'FROM pg_stat_user_tables' "$STATE/session-$n"; then echo 3; fi ;;
  *) echo "unexpected kubectl $*" >&2; exit 1 ;;
esac
STUB
chmod +x "$BIN/kubectl"
run() { env PATH="$BIN:$PATH" STATE="$STATE" BACKUP_ENVIRONMENT_FILE=/nonexistent BACKUP_DIR="$STATE/k3s" \
  "$ROOT/scripts/restore-database.sh" "$@" > "$STATE/out" 2>&1; }

run --list || fail "--list fails: $(cat "$STATE/out")"
grep -q '^20261207T201500Z  on this server$' "$STATE/out" || fail "--list does not show the dump: $(cat "$STATE/out")"
if run nothere; then fail 'A database the dump lacks is restored'; fi
grep -q 'has no database nothere' "$STATE/out" || fail "No message for a missing database: $(cat "$STATE/out")"

rm -f "$STATE"/session-* "$STATE/sessions"
run shop || fail "A sandbox restore fails: $(cat "$STATE/out")"
restore="$STATE/session-$(cat "$STATE/sessions")"
head -n 2 "$restore" | grep -qx secret || fail 'The password is not passed on standard input'
grep -qx 'CREATE DATABASE shop_restored_20261207t201500 WITH TEMPLATE = template0 ENCODING = '"'UTF8';" "$restore" || \
  fail "The sandbox restore does not create shop_restored_20261207t201500"
! grep -q -e RENAME -e pg_terminate_backend -e 'DROP DATABASE' "$STATE"/session-* || fail 'A sandbox restore touched the live database'
! grep -Fq -- secret "$STATE/out" || fail 'The password reached the output'

rm -f "$STATE"/session-* "$STATE/sessions"
if run shop --in-place < /dev/null; then fail 'An in-place restore ran without confirmation'; fi
[[ ! -e "$STATE/session-2" ]] || fail 'Something changed before the confirmation'
run shop --in-place --yes || fail "An in-place restore fails: $(cat "$STATE/out")"
grep -q 'ALTER DATABASE shop ALLOW_CONNECTIONS false;' "$STATE"/session-* || fail 'The live database stays open during the restore'
grep -Eq 'ALTER DATABASE shop RENAME TO shop_before_[0-9]{8}t[0-9]{6};' "$STATE"/session-* || fail 'The live database is not kept'
! grep -q 'DROP DATABASE' "$STATE"/session-* || fail 'An in-place restore drops a database'
grep -qx "CREATE DATABASE shop WITH TEMPLATE = template0 ENCODING = 'UTF8';" "$STATE"/session-* || fail 'The database is not restored under its name'
run --databases || fail "--databases fails: $(cat "$STATE/out")"
[[ "$(cat "$STATE/out")" == "$(printf 'shop\ncrm')" ]] || fail "--databases lists $(cat "$STATE/out")"
rm -f "$STATE"/session-* "$STATE/sessions"
run shop --check || fail "A check fails: $(cat "$STATE/out")"
grep -q 'Checked shop from 20261207T201500Z: restored in [0-9]* s with 3 tables (live: 3), copy dropped.' "$STATE/out" || \
  fail "No check result: $(cat "$STATE/out")"
grep -qx 'DROP DATABASE shop_restored_20261207t201500;' "$STATE/session-$(cat "$STATE/sessions")" || fail 'The checked copy is not dropped'
if run shop --check --in-place --yes; then fail 'A check ran in place'; fi
# systemd starts services with SIGPIPE ignored: gzip then exits 2 on the closed
# pipe instead of dying of the signal, and the restore is still whole.
env PATH="$BIN:$PATH" STATE="$STATE" BACKUP_ENVIRONMENT_FILE=/nonexistent BACKUP_DIR="$STATE/k3s" \
  bash -c 'trap "" PIPE; exec "$0" "$@"' "$ROOT/scripts/restore-database.sh" shop --check > "$STATE/out" 2>&1 || \
  fail "A check under systemd's ignored SIGPIPE fails: $(cat "$STATE/out")"
! grep -q 'Broken pipe' "$STATE/out" || fail "The dump stream's expected broken pipe is shown"
echo "[PASS] One database is restored beside the live one, checked and dropped, or in place after keeping it ($(IFS=,; echo "${implementations[*]}"))"
