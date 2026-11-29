#!/usr/bin/env python3
"""Copy an application's production database into a test environment, with its
personal data masked (TODO §46, production-like test data).

  refresh-test-data.py --config INVENTORY --application shop --anonymize infra/anonymize.sql \\
      [--to uat] [--confirm shop-uat]

The application owns the anonymisation: a SQL file in its repository that
masks or deletes personal data (names, e-mail addresses, phone numbers, free
text). The refresh runs as one transaction on the shared PostgreSQL:

  1. drop everything the target environment's role owns in its database;
  2. restore the production dump (schema and data, no owners or grants) as that
     role, so the copy belongs to the test environment;
  3. run the application's anonymisation, as that role too;
  4. check every text column for e-mail addresses outside reserved test domains
     (example.com, .test, .invalid, ...) and every phone-named column for numbers
     that are not zeros, and abort on any;
  5. commit, and write a record of the refresh.

A failed step, the check included, rolls everything back: the test database
keeps its previous contents and no unmasked row is ever committed there. A
refresh without an anonymisation file is refused. Statement logging is off for
the session, so the data never reaches the database logs.
"""
import argparse
from datetime import datetime, timezone
import getpass
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
STATE = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "swirl-cloud/test-data-refresh"

# Reserved for documentation and testing (RFC 2606, RFC 6761).
TEST_DOMAINS = r"@([a-z0-9-]+\.)*(example\.(com|org|net)|example|invalid|test|localhost)\y"
EMAIL = r"[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}"
PHONE = r"\+?[0-9][0-9 .()/-]{6,}[0-9]"
# A masked number keeps at most a country code before zeros.
MASKED_PHONE = r"^\+?[0-9]{0,3}[ .()/-]*(0[ .()/-]*)+$"
PHONE_COLUMN = r"(phone|tel|mobile|portable|gsm|fax|whatsapp)"


def check_sql():
    """A DO block that raises, aborting the transaction, when personal data is left."""
    return f"""DO $check$
DECLARE
  item record;
  found bigint;
  report text := '';
BEGIN
  FOR item IN SELECT c.table_schema, c.table_name, c.column_name
              FROM information_schema.columns c
              JOIN information_schema.tables t USING (table_schema, table_name)
              WHERE c.table_schema NOT IN ('pg_catalog', 'information_schema') AND c.table_schema !~ '^pg_'
                AND t.table_type = 'BASE TABLE'
                AND c.data_type IN ('text', 'character varying', 'character')
              ORDER BY 1, 2, 3 LOOP
    EXECUTE format('SELECT count(*) FROM %I.%I WHERE %I ~* %L AND %I !~* %L', item.table_schema, item.table_name,
                   item.column_name, '{EMAIL}', item.column_name, '{TEST_DOMAINS}') INTO found;
    IF found > 0 THEN
      report := report || format('%s.%s: %s e-mail addresses; ', item.table_name, item.column_name, found);
    END IF;
    IF item.column_name ~* '{PHONE_COLUMN}' THEN
      EXECUTE format('SELECT count(*) FROM %I.%I WHERE %I ~ %L AND %I !~ %L', item.table_schema, item.table_name,
                     item.column_name, '{PHONE}', item.column_name, '{MASKED_PHONE}') INTO found;
      IF found > 0 THEN
        report := report || format('%s.%s: %s phone numbers; ', item.table_name, item.column_name, found);
      END IF;
    END IF;
  END LOOP;
  IF report <> '' THEN
    RAISE EXCEPTION 'unmasked personal data, nothing was committed: %', report;
  END IF;
END
$check$;
"""


def refresh_sql(role, database, dump, anonymize):
    """The whole refresh, as one transaction for psql."""
    return "\n".join([
        "\\set ON_ERROR_STOP on",
        "BEGIN;",
        # Production rows must not reach the database logs.
        "SET LOCAL log_statement = 'none';",
        "SET LOCAL log_min_duration_statement = -1;",
        "SET LOCAL log_min_error_statement = panic;",
        f"DROP OWNED BY {role};",
        # DROP OWNED also revokes the role's own grants; give back what onboarding gave.
        f"GRANT CONNECT ON DATABASE {database} TO {role};",
        f"GRANT USAGE, CREATE ON SCHEMA public TO {role};",
        f"SET ROLE {role};",
        dump.rstrip("\n"),
        "SET search_path TO public;",
        "-- The application's anonymisation",
        anonymize.rstrip("\n"),
        "RESET ROLE;",
        check_sql(),
        "COMMIT;",
        ""])


def main(argv=None, run=subprocess.run):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", "--inventory", dest="config", required=True)
    parser.add_argument("--application", required=True)
    source_file = parser.add_mutually_exclusive_group(required=True)
    source_file.add_argument("--anonymize", type=Path, help="the application's anonymisation SQL")
    source_file.add_argument("--repository", type=Path,
                             help="the application's checkout: the file its contract names (deployment.anonymize)")
    parser.add_argument("--from", dest="source", default="prod", choices=("prod",))
    parser.add_argument("--to", dest="target", default="uat", choices=("int", "uat"))
    parser.add_argument("--from-database", help="the production database, when it is not <app>_prod (an adopted one)")
    parser.add_argument("--confirm", help="<application>-<environment>, to confirm without a prompt")
    args = parser.parse_args(argv)
    spec = importlib.util.spec_from_file_location("application_data", ROOT / "scripts/configure-application-data.py")
    data = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(data)
    if args.repository:
        try:
            contract = json.loads((args.repository / "infra/onboarding.json").read_text())
            declared = contract["deployment"]["anonymize"]
        except (OSError, ValueError, KeyError, TypeError):
            raise SystemExit("The repository's infra/onboarding.json declares no deployment.anonymize file") from None
        if not isinstance(declared, str) or ".." in declared.split("/") or not declared.startswith("infra/"):
            raise SystemExit("deployment.anonymize must name a file under infra/")
        args.anonymize = args.repository / declared
    try:
        anonymize = args.anonymize.read_text()
    except OSError as error:
        raise SystemExit(f"Cannot read the anonymisation file: {error}") from None
    if not anonymize.strip():
        raise SystemExit("The anonymisation file is empty; a refresh without masking is refused")
    inventory = data.load_inventory(args.config, allow_partial=True)
    for environment in (args.source, args.target):
        if environment not in inventory["environments"]:
            raise SystemExit(f"{environment} is not a registered environment")
    source = data.identity(args.application, args.source, args.from_database)
    target = data.identity(args.application, args.target)
    expected = f"{args.application}-{args.target}"
    confirmation = args.confirm
    if confirmation is None and sys.stdin.isatty():
        confirmation = input(f"This replaces every object of {target['database']} with a masked copy of "
                             f"{source['database']}. Type {expected} to continue: ").strip()
    if confirmation != expected:
        raise SystemExit(f"Not confirmed (type or pass --confirm {expected}); nothing was changed")
    services = data.Services(None, data.kubectl, {"APPLICATION_NAME": args.application,
                             "GITLAB_PROJECT_ID": "data", "GITLAB_PROJECT_PATH": "application-data"})
    with services._vault() as api:
        admin, _ = data.Services._kv_get(api, "infra/postgres")
    pod = data.postgres_target()
    psql_env = 'IFS= read -r PGPASSWORD; export PGPASSWORD; export PGCONNECT_TIMEOUT=10;'
    dump = run(["kubectl", "-n", "infra", "exec", "-i", pod, "--", "sh", "-ec",
                psql_env + ' exec pg_dump --no-owner --no-privileges -h postgres.infra.svc.cluster.local -U "$1" -d "$2"',
                "pg_dump", admin["username"], source["database"]], input=admin["password"] + "\n",
               capture_output=True, text=True, timeout=3600)
    if dump.returncode:
        raise SystemExit("pg_dump of the production database failed: " + (dump.stderr.strip().splitlines() or ["?"])[-1][:300])
    sql = refresh_sql(target["username"], target["database"], dump.stdout, anonymize)
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    result = run(["kubectl", "-n", "infra", "exec", "-i", pod, "--", "sh", "-ec",
                  psql_env + ' exec psql -X -q -h postgres.infra.svc.cluster.local -U "$1" -d "$2"',
                  "psql", admin["username"], target["database"]], input=admin["password"] + "\n" + sql,
                 capture_output=True, text=True, timeout=3600)
    record = {"application": args.application, "from": source["database"], "to": target["database"], "started": started,
              "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"), "operator": getpass.getuser(),
              "anonymize_sha256": hashlib.sha256(anonymize.encode()).hexdigest(),
              "result": "refreshed" if result.returncode == 0 else "rolled back"}
    if result.returncode:
        reason = next((line for line in reversed(result.stderr.splitlines()) if "ERROR" in line), "psql failed")
        record["error"] = reason[:500]
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = STATE / f"{args.application}-{args.target}-{started.replace(':', '')}.json"
    path.write_text(json.dumps(record, indent=2) + "\n")
    if result.returncode:
        raise SystemExit(f"Refresh rolled back, {target['database']} is unchanged: {record['error']}\nRecord: {path}")
    print(f"{target['database']} now holds a masked copy of {source['database']}. Record: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
