#!/usr/bin/env python3
"""Guards for refresh-test-data.py: the refresh is one transaction, signed in as
the test environment's role, that drops its objects, restores production, runs
the application's masking inside one server-side EXECUTE and checks for e-mail
addresses and phone numbers before committing. Against a throwaway PostgreSQL
(skipped without its server binaries): a complete masking replaces uat with a
masked copy that uat's role owns and can still read; an incomplete one rolls
back and leaves uat as it was; reserved test domains and zeroed numbers pass the
check; masking SQL that tries to become superuser, run a shell through psql or
commit before the check gets nowhere."""
import glob
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("refresh", ROOT / "scripts/refresh-test-data.py")
refresh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(refresh)
BIN = next(iter(sorted(glob.glob("/usr/lib/postgresql/*/bin"))), None)


class Sql(unittest.TestCase):
    def test_order_of_the_transaction(self):
        sql = refresh.refresh_sql("shop_uat", "shop_uat", "CREATE TABLE t (a int);\n", "UPDATE t SET a = 0;\n", key="k1")
        steps = ["BEGIN;", "DROP OWNED BY shop_uat;", "GRANT CONNECT ON DATABASE shop_uat TO shop_uat;",
                 "CREATE TABLE t (a int);", "\\restrict k1", "DO $refresh_k1$ BEGIN EXECUTE $anonymize_k1$",
                 "UPDATE t SET a = 0;", "$anonymize_k1$; END $refresh_k1$;", "\\unrestrict k1", "DO $check$", "COMMIT;"]
        positions = [sql.index(step) for step in steps]
        self.assertEqual(sorted(positions), positions, "steps out of order")
        self.assertTrue(sql.startswith("\\set ON_ERROR_STOP on"))
        # Signed in as the role: nothing switches roles or needs a superuser.
        self.assertNotIn("SET ROLE", sql)
        self.assertNotIn("log_statement", sql)
        with self.assertRaisesRegex(ValueError, "quoting tag"):
            refresh.refresh_sql("shop_uat", "shop_uat", "", "UPDATE t SET a = 0; $anonymize_k1$; DROP x;", key="k1")
        self.assertNotEqual(refresh.refresh_sql("r", "d", "", "x", ), refresh.refresh_sql("r", "d", "", "x"), "the key is random")
        self.assertIn("ALTER ROLE shop_uat IN DATABASE shop_uat SET log_statement = 'none';",
                      refresh.logging_sql("shop_uat", "shop_uat", True))
        self.assertIn("ALTER ROLE shop_uat IN DATABASE shop_uat RESET log_min_error_statement;",
                      refresh.logging_sql("shop_uat", "shop_uat", False))

    def test_a_refresh_without_masking_is_refused(self):
        with tempfile.NamedTemporaryFile("w", suffix=".sql") as empty:
            empty.write("  \n")
            empty.flush()
            with self.assertRaisesRegex(SystemExit, "without masking is refused"):
                refresh.main(["--config", "x", "--application", "shop", "--anonymize", empty.name])


    def test_the_contract_names_the_masking_file(self):
        import json
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "infra").mkdir()
            (root / "infra/onboarding.json").write_text(json.dumps({"deployment": {}}))
            with self.assertRaisesRegex(SystemExit, "declares no deployment.anonymize"):
                refresh.main(["--config", "x", "--application", "shop", "--repository", directory])
            (root / "infra/onboarding.json").write_text(json.dumps({"deployment": {"anonymize": "infra/../../etc/passwd"}}))
            with self.assertRaisesRegex(SystemExit, "under infra/"):
                refresh.main(["--config", "x", "--application", "shop", "--repository", directory])
            (root / "infra/onboarding.json").write_text(json.dumps({"deployment": {"anonymize": "infra/anonymize.sql"}}))
            (root / "infra/anonymize.sql").write_text("")
            with self.assertRaisesRegex(SystemExit, "without masking is refused"):
                refresh.main(["--config", "x", "--application", "shop", "--repository", directory])

    def test_the_repository_must_be_the_applications_own(self):
        """Another application's checkout would mask this one's production copy
        with the wrong rules: its published Application must be <application>-<to>."""
        import json
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "infra/argocd").mkdir(parents=True)
            (root / "infra/onboarding.json").write_text(json.dumps({"deployment": {"anonymize": "infra/anonymize.sql"}}))
            (root / "infra/anonymize.sql").write_text("UPDATE customers SET email = 'x@example.invalid';\n")
            for published in (None, "not: [yaml", "metadata: {name: other-uat}", "metadata: {name: shop-int}"):
                if published is not None:
                    (root / "infra/argocd/uat.yaml").write_text(published)
                with self.subTest(published=published), self.assertRaisesRegex(SystemExit, "does not publish shop-uat"):
                    refresh.main(["--config", "x", "--application", "shop", "--repository", directory])
            (root / "infra/argocd/uat.yaml").write_text("metadata: {name: shop-uat}\n")
            # Its own checkout passes this check and stops later, at the missing inventory "x".
            with self.assertRaises(BaseException) as raised:
                refresh.main(["--config", "x", "--application", "shop", "--repository", directory])
            self.assertNotIn("does not publish", str(raised.exception))

    def test_the_contract_entry_is_validated(self):
        import sys
        sys.path.insert(0, str(ROOT / "scripts/lib"))
        from environment_onboarding import validate_declaration
        from repository_onboarding import OnboardingError
        base = {"inventory": "infra/deployment-environments.json", "settingsDirectory": "infra/environments",
                "defaultEnvironment": "int", "dataServices": ["postgres", "redis", "kafka"]}
        validate_declaration({"deployment": {**base, "anonymize": "infra/anonymize.sql"}})
        for bad in ("anonymize.sql", "infra/../x.sql", "infra/anonymize.sh", 1):
            with self.subTest(bad), self.assertRaises(OnboardingError):
                validate_declaration({"deployment": {**base, "anonymize": bad}})


def as_postgres(*command, **kwargs):
    prefix = [] if os.geteuid() != 0 else ["runuser", "-u", "postgres", "--"]
    return subprocess.run([*prefix, *command], capture_output=True, text=True, **kwargs)


@unittest.skipUnless(BIN and (os.geteuid() != 0 or shutil.which("runuser")), "PostgreSQL server binaries are required")
class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.mkdtemp()
        os.chmod(cls.directory, 0o777)
        cls.data = os.path.join(cls.directory, "data")
        result = as_postgres(f"{BIN}/initdb", "-D", cls.data, "-A", "trust", "-U", "admin")
        if result.returncode:
            raise unittest.SkipTest("initdb failed: " + result.stderr[-200:])
        cls.port = "55432"
        result = as_postgres(f"{BIN}/pg_ctl", "-D", cls.data, "-w", "-l", os.path.join(cls.directory, "log"), "-o",
                             f"-k {cls.directory} -p {cls.port} -c listen_addresses=''", "start")
        if result.returncode:
            raise unittest.SkipTest("PostgreSQL did not start: " + result.stderr[-200:])

    @classmethod
    def tearDownClass(cls):
        as_postgres(f"{BIN}/pg_ctl", "-D", cls.data, "-m", "immediate", "stop")
        shutil.rmtree(cls.directory, ignore_errors=True)

    def psql(self, sql, database="postgres", user="admin", check=True):
        result = as_postgres(f"{BIN}/psql", "-X", "-qAt", "-h", self.directory, "-p", self.port, "-U", user, "-d", database,
                             input=sql)
        if check and result.returncode:
            self.fail(result.stderr)
        return result

    def setUp(self):
        self.psql("DROP DATABASE IF EXISTS shop_prod; DROP DATABASE IF EXISTS shop_uat;"
                  "DROP ROLE IF EXISTS shop_prod; DROP ROLE IF EXISTS shop_uat;"
                  "CREATE ROLE shop_prod LOGIN; CREATE ROLE shop_uat LOGIN;"
                  "CREATE DATABASE shop_prod OWNER shop_prod; CREATE DATABASE shop_uat OWNER shop_uat;"
                  "REVOKE CONNECT ON DATABASE shop_uat FROM PUBLIC; GRANT CONNECT ON DATABASE shop_uat TO shop_uat;")
        self.psql("SET ROLE shop_prod;"
                  "CREATE TABLE customers (id serial PRIMARY KEY, name text, email text, phone varchar(30), note text);"
                  "INSERT INTO customers (name, email, phone, note) VALUES"
                  " ('Ada Lovelace', 'ada@realmail.fr', '+33 6 12 34 56 78', 'call before noon'),"
                  " ('Alan Turing', 'alan@company.co.uk', '06.98.76.54.32', 'contact: alan.t@home.org');"
                  "CREATE TABLE orders (id serial, customer int, total numeric); INSERT INTO orders VALUES (1, 1, 42), (2, 2, 7);",
                  database="shop_prod")
        self.psql("SET ROLE shop_uat; CREATE TABLE old_fixture (x int); INSERT INTO old_fixture VALUES (1);", database="shop_uat")

    def run_refresh(self, anonymize):
        dump = as_postgres(f"{BIN}/pg_dump", "--no-owner", "--no-privileges", "-h", self.directory,
                           "-p", self.port, "-U", "admin", "-d", "shop_prod")
        self.assertEqual(0, dump.returncode, dump.stderr)
        self.psql(refresh.logging_sql("shop_uat", "shop_uat", True), database="shop_uat")
        try:
            return self.psql(refresh.refresh_sql("shop_uat", "shop_uat", dump.stdout, anonymize), database="shop_uat",
                             user="shop_uat", check=False)
        finally:
            self.psql(refresh.logging_sql("shop_uat", "shop_uat", False), database="shop_uat")

    def test_complete_masking_is_committed_and_owned_by_the_test_role(self):
        result = self.run_refresh("UPDATE customers SET name = 'Customer ' || id, email = 'customer' || id || '@example.com',"
                                  " phone = '+33 0 00 00 00 00', note = NULL;")
        self.assertEqual(0, result.returncode, result.stderr)
        rows = self.psql("SELECT email, phone FROM customers ORDER BY id;", database="shop_uat", user="shop_uat").stdout.split()
        self.assertEqual(["customer1@example.com|+33", "0", "00", "00", "00", "00", "customer2@example.com|+33"], rows[:7])
        self.assertEqual("2", self.psql("SELECT count(*) FROM orders;", database="shop_uat", user="shop_uat").stdout.strip())
        self.assertEqual("shop_uat", self.psql("SELECT tableowner FROM pg_tables WHERE tablename = 'customers';",
                                               database="shop_uat").stdout.strip())
        self.assertEqual("", self.psql("SELECT tablename FROM pg_tables WHERE tablename = 'old_fixture';",
                                       database="shop_uat").stdout.strip(), "the old contents are gone")
        self.assertEqual("ada@realmail.fr", self.psql("SELECT email FROM customers WHERE id = 1;",
                                                      database="shop_prod").stdout.strip(), "production is untouched")

    def test_incomplete_masking_rolls_back(self):
        result = self.run_refresh("UPDATE customers SET email = 'customer' || id || '@example.com';")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("unmasked personal data", result.stderr)
        self.assertIn("customers.phone: 2 phone numbers", result.stderr)
        self.assertIn("customers.note: 1 e-mail addresses", result.stderr)
        self.assertEqual("1", self.psql("SELECT count(*) FROM old_fixture;", database="shop_uat", user="shop_uat").stdout.strip(),
                         "uat keeps its previous contents")
        self.assertEqual("", self.psql("SELECT tablename FROM pg_tables WHERE tablename = 'customers';",
                                       database="shop_uat").stdout.strip())

    def test_a_failing_masking_statement_rolls_back(self):
        result = self.run_refresh("UPDATE no_such_table SET x = 1;")
        self.assertNotEqual(0, result.returncode)
        self.assertEqual("1", self.psql("SELECT count(*) FROM old_fixture;", database="shop_uat").stdout.strip())

    def test_masking_sql_cannot_escape_the_role(self):
        marker = Path(self.directory) / "pwned"
        for anonymize in ("RESET ROLE; ALTER ROLE shop_uat SUPERUSER;",
                          f"\\! touch {marker}\nUPDATE customers SET email = NULL;",
                          "UPDATE customers SET email = 'customer' || id || '@example.com'; COMMIT;"):
            with self.subTest(anonymize=anonymize):
                result = self.run_refresh(anonymize)
                self.assertNotEqual(0, result.returncode)
                self.assertEqual("f", self.psql("SELECT rolsuper FROM pg_roles WHERE rolname = 'shop_uat';").stdout.strip())
                self.assertFalse(marker.exists(), "a psql meta-command ran")
                self.assertEqual("1", self.psql("SELECT count(*) FROM old_fixture;", database="shop_uat").stdout.strip(),
                                 "uat keeps its previous contents")
        # The role's settings are back to the server's after every refresh.
        self.assertEqual("", self.psql("SELECT setconfig FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole "
                                       "WHERE r.rolname = 'shop_uat';").stdout.strip())


if __name__ == "__main__":
    unittest.main()
