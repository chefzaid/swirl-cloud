#!/usr/bin/env python3
"""An application's PostgreSQL provisioning login (scripts/provision-postgres-login.py):
the application creates its own database and role with its own setup Job, signing
in with <application>_provisioner (CREATEDB, CREATEROLE, nothing more) instead of
the platform's administrator. Only the application's own roles can be handed to
the login, never the platform's or one with other rights; the login is created
or updated without a password in the server log, and its password goes to the
application's own Vault path. Version-1 contracts ask for it with "postgres",
and onboarding provides it after claiming the name, before anything else."""
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts/lib"))
spec = importlib.util.spec_from_file_location("postgres_login", ROOT / "scripts/provision-postgres-login.py")
login = importlib.util.module_from_spec(spec)
spec.loader.exec_module(login)
from onboarding_services import ServiceError  # noqa: E402
from repository_onboarding import Onboarding, OnboardingError, validate_contract  # noqa: E402


class Names(unittest.TestCase):
    def test_the_login_and_the_roles_it_may_adopt_are_the_applications(self):
        self.assertEqual(("travelmapster_provisioner", ["travelmapster_user"]),
                         login.names("travelmapster", ["travelmapster_user", "travelmapster_user"]))
        self.assertEqual(("swirl_website_provisioner", ["swirl_website_user", "swirl_website"]),
                         login.names("swirl-website", ["swirl_website_user", "swirl_website"]))
        for role in ("indezy_user", "admin", "keycloak", "postgres", "travelmapster_provisioner",
                     "Travelmapster_user", "travelmapster_user; DROP", "travelmappers_user"):
            with self.subTest(role=role), self.assertRaisesRegex(ServiceError, "adopt-role"):
                login.names("travelmapster", [role])
        for application in ("keycloak", "odoo", "Shop", "-x", "a" * 40):
            with self.subTest(application=application), self.assertRaises(ServiceError):
                login.names(application, [])

    def test_the_login_can_create_but_not_escalate_and_logs_no_password(self):
        sql = login.login_sql("shop_provisioner", "p" * 40, exists=False)
        self.assertTrue(sql.startswith("SET log_statement = 'none';"))
        self.assertIn("CREATE ROLE shop_provisioner LOGIN NOSUPERUSER CREATEDB CREATEROLE NOREPLICATION NOBYPASSRLS "
                      "CONNECTION LIMIT 5 PASSWORD", sql)
        self.assertIn("ALTER ROLE shop_provisioner SET createrole_self_grant = 'set, inherit';", sql)
        self.assertIn("ALTER ROLE shop_provisioner SET log_statement = 'none';", sql)
        self.assertIn("ALTER ROLE shop_provisioner LOGIN", login.login_sql("shop_provisioner", "p" * 40, exists=True))
        for password in ("short", "p" * 40 + "'; DROP ROLE admin; --"):
            with self.subTest(password=password), self.assertRaises(ServiceError):
                login.login_sql("shop_provisioner", password, exists=False)

    def test_only_a_plain_login_is_adopted(self):
        login.adoptable("shop_user:false", "shop_user")
        for row in ("", "shop_user:true"):
            with self.subTest(row=row), self.assertRaises(ServiceError):
                login.adoptable(row, "shop_user")


class Main(unittest.TestCase):
    def run_main(self, rows, argv=("--application", "shop", "--adopt-role", "shop_user")):
        executed, written = [], []
        def postgres(sql, _target, credential, database="postgres"):
            executed.append((credential["username"], sql))
            if sql.startswith("SELECT rolname"):
                name = "shop_provisioner" if "rolname='shop_provisioner'" in sql else "shop_user"
                return rows.get(name, "")
            if sql == "SELECT current_user;\n":
                return credential["username"]
            return ""
        def credentials(_api, path, expected):
            written.append(path)
            return {**expected, "password": "s" * 40}
        data = SimpleNamespace(kubectl=None, postgres_target=lambda: "pod", postgres=postgres, credentials=credentials)
        vault = mock.MagicMock()
        with mock.patch.object(login, "application_data", return_value=data), \
                mock.patch.object(login.Services, "_vault", return_value=vault), \
                mock.patch.object(login.Services, "_kv_get", return_value=({"username": "admin", "password": "a"}, 1)), \
                mock.patch("builtins.print"):
            login.main(list(argv))
        return executed, written

    def test_a_new_login_adopts_the_existing_role(self):
        executed, written = self.run_main({"shop_user": "shop_user:false"})
        self.assertEqual(["apps/shop/postgres-admin"], written)
        statements = [sql for user, sql in executed if user == "admin"]
        self.assertTrue(any("CREATE ROLE shop_provisioner" in sql for sql in statements))
        self.assertIn("GRANT shop_user TO shop_provisioner WITH ADMIN TRUE, SET TRUE, INHERIT TRUE;\n", statements)
        self.assertEqual(("shop_provisioner", "SELECT current_user;\n"), executed[-1])

    def test_a_rerun_updates_the_login(self):
        executed, _ = self.run_main({"shop_provisioner": "shop_provisioner:false", "shop_user": "shop_user:false"})
        self.assertTrue(any("ALTER ROLE shop_provisioner LOGIN" in sql for _, sql in executed))

    def test_nothing_changes_for_an_elevated_role_or_login(self):
        for rows in ({"shop_user": "shop_user:true"}, {"shop_user": ""},
                     {"shop_provisioner": "shop_provisioner:true", "shop_user": "shop_user:false"}):
            with self.subTest(rows=rows), self.assertRaises(ServiceError):
                self.run_main(rows)


class Contract(unittest.TestCase):
    def contract(self, **fields):
        import json
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (directory / "infra").mkdir()
        (directory / "infra/onboarding.json").write_text(json.dumps({"version": 1, **fields}))
        return directory

    def test_postgres_names_only_the_roles_to_adopt(self):
        for value in ({"adoptRoles": ["shop_user", "Bad Name"]}, {"adoptRoles": "shop_user"}, {"database": "shop"}, []):
            with self.subTest(value=value), self.assertRaisesRegex(OnboardingError, "postgres may only list adoptRoles"):
                validate_contract(self.contract(postgres=value))

    def test_onboarding_provides_the_login_after_the_claim(self):
        source = (ROOT / "scripts/lib/repository_onboarding.py").read_text()
        claim, provide = source.index("services.claim_name()"), source.index("self.postgres_login(")
        self.assertLess(claim, provide)
        for later in ("services.provision(", "self.repository_credentials(", "self.bootstrap(", "publish_dns("):
            self.assertLess(provide, source.index(later), later)
        runner = SimpleNamespace(gitlab=None, kubectl=None, public_url="https://gitlab.example.com")
        with mock.patch("repository_onboarding.subprocess.run",
                        return_value=SimpleNamespace(returncode=0, stdout="ok", stderr="")) as run, mock.patch("builtins.print"):
            Onboarding(runner).postgres_login("shop", ["shop_user"])
        self.assertEqual(["--application", "shop", "--adopt-role", "shop_user"], run.call_args.args[0][2:])
        with mock.patch("repository_onboarding.subprocess.run",
                        return_value=SimpleNamespace(returncode=1, stdout="", stderr="[ERROR] elevated")):
            with self.assertRaisesRegex(OnboardingError, "elevated"):
                Onboarding(runner).postgres_login("shop", [])


if __name__ == "__main__":
    unittest.main()
