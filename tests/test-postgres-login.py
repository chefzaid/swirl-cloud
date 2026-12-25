#!/usr/bin/env python3
"""An application's PostgreSQL provisioning login (scripts/provision-postgres-login.py):
the application creates its own database and role with its own setup Job, signing
in with <application>_provisioner (CREATEDB, CREATEROLE, nothing more) instead of
the platform's administrator. Only the application's own roles can be handed to
the login, never the platform's or one with other rights; the login is created
or updated without a password in the server log, and its password goes to the
application's own Vault path. Version-1 contracts ask for it with "postgres",
and onboarding provides it after claiming the name, before anything else.
A version-2 environment gets <application>_<environment>_provisioner, which may
adopt only that environment's role, and a login whose password is not at the
application's own path (the same name from another application) is never
taken over. A role named after another application whose name extends this
one's (swirl_website_user for "swirl" beside "swirl-website") is that one's."""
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
ServiceError = login.ServiceError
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
        for application in ("keycloak", "odoo", "unleash", "matomo", "cloud-control-plane", "swirl-cloud", "Shop", "-x", "a" * 40):
            with self.subTest(application=application), self.assertRaises(ServiceError):
                login.names(application, [])

    def test_an_environment_login_adopts_only_the_environments_role(self):
        self.assertEqual(("swirl_demo_app_int_provisioner", ["swirl_demo_app_int"]),
                         login.names("swirl-demo-app", ["swirl_demo_app_int"], "int"))
        self.assertEqual("apps/swirl-demo-app/int/postgres-admin", login.vault_path("swirl-demo-app", "int"))
        self.assertEqual("apps/swirl-demo-app/postgres-admin", login.vault_path("swirl-demo-app"))
        for role in ("swirl_demo_app_uat", "swirl_demo_app_prod", "swirl_demo_app", "swirl_demo_app_int_user",
                     "swirl_demo_app_int_provisioner", "admin"):
            with self.subTest(role=role), self.assertRaisesRegex(ServiceError, "adopt-role"):
                login.names("swirl-demo-app", [role], "int")
        with self.assertRaises(ServiceError):
            login.names("swirl-demo-app", [], "qa")

    def test_a_role_named_after_a_longer_application_is_that_applications(self):
        claimed = ["swirl", "swirl-website", "swirl-demo-app", "shop-int"]
        self.assertEqual("swirl-website", login.holder("swirl_website_user", claimed))
        self.assertEqual("swirl", login.holder("swirl_user", claimed))
        self.assertIsNone(login.holder("indezy_user", claimed))
        self.assertEqual(("swirl_provisioner", ["swirl_user", "swirl"]),
                         login.names("swirl", ["swirl_user", "swirl"], claimed=claimed))
        self.assertEqual(("swirl_website_provisioner", ["swirl_website_user"]),
                         login.names("swirl-website", ["swirl_website_user"], claimed=claimed))
        for application, role in (("swirl", "swirl_website_user"), ("swirl", "swirl_website"),
                                  ("swirl", "swirl_demo_app_int"), ("swirl-demo", "swirl_demo_app_prod")):
            with self.subTest(role=role), self.assertRaisesRegex(ServiceError, "named after the application"):
                login.names(application, [role], claimed=claimed)
        # A version-1 application "shop-int" holds shop_int, which version-2 "shop" would also name in int.
        with self.assertRaisesRegex(ServiceError, "named after the application shop-int"):
            login.names("shop", ["shop_int"], "int", claimed=claimed)

    def test_the_login_can_create_but_not_escalate_and_logs_no_password(self):
        sql = login.login_sql("shop_provisioner", "p" * 40, exists=False)
        self.assertTrue(sql.startswith("SET log_statement = 'none';"))
        self.assertIn("CREATE ROLE shop_provisioner LOGIN NOSUPERUSER CREATEDB CREATEROLE NOREPLICATION NOBYPASSRLS "
                      "CONNECTION LIMIT 5 PASSWORD", sql)
        self.assertIn("ALTER ROLE shop_provisioner SET createrole_self_grant = 'set, inherit';", sql)
        self.assertIn("ALTER ROLE shop_provisioner SET log_statement = 'none';", sql)
        self.assertIn('GRANT CONNECT ON DATABASE "postgres" TO "shop_provisioner";', sql)
        alter_sql = login.login_sql("shop_provisioner", "p" * 40, exists=True)
        self.assertIn("ALTER ROLE shop_provisioner LOGIN", alter_sql)
        self.assertIn('GRANT CONNECT ON DATABASE "postgres" TO "shop_provisioner";', alter_sql)
        for password in ("short", "p" * 40 + "'; DROP ROLE admin; --"):
            with self.subTest(password=password), self.assertRaises(ServiceError):
                login.login_sql("shop_provisioner", password, exists=False)

    def test_only_a_plain_login_is_adopted(self):
        login.adoptable("shop_user:false", "shop_user")
        for row in ("", "shop_user:true"):
            with self.subTest(row=row), self.assertRaises(ServiceError):
                login.adoptable(row, "shop_user")


class Main(unittest.TestCase):
    def run_main(self, rows, argv=("--application", "shop", "--adopt-role", "shop_user"), stored=True, claimed=("shop",)):
        executed, written = [], []
        def postgres(sql, _target, credential, database="postgres"):
            executed.append((credential["username"], sql))
            if sql.startswith("SELECT rolname"):
                return next((row for name, row in rows.items() if f"rolname='{name}';" in sql), "")
            if sql == "SELECT current_user;\n":
                return credential["username"]
            return ""
        def credentials(_api, path, expected):
            written.append(path)
            return {**expected, "password": "s" * 40}
        data = SimpleNamespace(kubectl=None, postgres_target=lambda: "pod", postgres=postgres, credentials=credentials)
        vault = mock.MagicMock()
        api = vault.__enter__.return_value
        api.request.side_effect = lambda method, path, **_: (
            {"data": {"keys": [name + "/" for name in claimed]}} if path == "/v1/secret/metadata/apps?list=true" else None)
        with mock.patch.object(login, "application_data", return_value=data), \
                mock.patch.object(login.Services, "_vault", return_value=vault), \
                mock.patch.object(login.Services, "_kv_get", side_effect=lambda _api, path: (
                    {"username": "admin", "password": "a"} if path == "infra/postgres" or stored else {}, 1)), \
                mock.patch("builtins.print"):
            login.main(list(argv))
        return executed, written

    def test_a_new_login_adopts_the_existing_role(self):
        executed, written = self.run_main({"shop_user": "shop_user:false"})
        self.assertEqual(["apps/shop/postgres-admin"], written)
        statements = [sql for user, sql in executed if user == "admin"]
        self.assertTrue(any("CREATE ROLE shop_provisioner" in sql for sql in statements))
        self.assertTrue(any('GRANT CONNECT ON DATABASE "postgres" TO "shop_provisioner";' in sql for sql in statements))
        self.assertIn("GRANT shop_user TO shop_provisioner WITH ADMIN TRUE, SET TRUE, INHERIT TRUE;\n", statements)
        self.assertEqual(("shop_provisioner", "SELECT current_user;\n"), executed[-1])

    def test_a_rerun_updates_the_login(self):
        executed, _ = self.run_main({"shop_provisioner": "shop_provisioner:false", "shop_user": "shop_user:false"})
        self.assertTrue(any("ALTER ROLE shop_provisioner LOGIN" in sql for _, sql in executed))

    def test_an_environment_login_adopts_the_environments_role(self):
        executed, written = self.run_main({"swirl_demo_app_prod": "swirl_demo_app_prod:false"},
                                          ("--application", "swirl-demo-app", "--environment", "prod",
                                           "--adopt-role", "swirl_demo_app_prod"))
        self.assertEqual(["apps/swirl-demo-app/prod/postgres-admin"], written)
        statements = [sql for user, sql in executed if user == "admin"]
        self.assertTrue(any("CREATE ROLE swirl_demo_app_prod_provisioner" in sql for sql in statements))
        self.assertIn("GRANT swirl_demo_app_prod TO swirl_demo_app_prod_provisioner WITH ADMIN TRUE, SET TRUE, INHERIT TRUE;\n",
                      statements)

    def test_another_applications_login_of_the_same_name_is_not_taken_over(self):
        # A version-1 application "shop-int" and a version-2 "shop" in int would both
        # name their login shop_int_provisioner; only the one holding its password updates it.
        with self.assertRaisesRegex(ServiceError, "holds no credential"):
            self.run_main({"shop_int_provisioner": "shop_int_provisioner:false"},
                          ("--application", "shop", "--environment", "int"), stored=False)
        executed, _ = self.run_main({"shop_int_provisioner": "shop_int_provisioner:false"},
                                    ("--application", "shop", "--environment", "int"))
        self.assertTrue(any("ALTER ROLE shop_int_provisioner LOGIN" in sql for _, sql in executed))

    def test_another_applications_role_is_refused_before_anything_changes(self):
        with self.assertRaisesRegex(ServiceError, "named after the application shop-users"):
            self.run_main({"shop_users_db": "shop_users_db:false"},
                          ("--application", "shop", "--adopt-role", "shop_users_db"), claimed=("shop", "shop-users"))
        executed, _ = self.run_main({"shop_users_db": "shop_users_db:false"},
                                    ("--application", "shop", "--adopt-role", "shop_users_db"))
        self.assertTrue(any(sql.startswith("GRANT shop_users_db TO shop_provisioner") for _, sql in executed))

    def test_a_role_not_created_yet_is_left_to_the_setup_job(self):
        # A fresh installation: the application's Job creates the role, which the login then owns.
        executed, written = self.run_main({})
        self.assertEqual(["apps/shop/postgres-admin"], written)
        self.assertFalse(any(sql.startswith("GRANT") for _, sql in executed))
        self.assertTrue(any("CREATE ROLE shop_provisioner" in sql for _, sql in executed))

    def test_nothing_changes_for_an_elevated_role_or_login(self):
        for rows in ({"shop_user": "shop_user:true"},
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
            with self.subTest(value=value):
                root = self.contract(postgres=value)
                with self.assertRaisesRegex(OnboardingError, "postgres may only list adoptRoles"):
                    validate_contract(root)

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
            onboarding = Onboarding(runner)
            with self.assertRaisesRegex(OnboardingError, "elevated"):
                onboarding.postgres_login("shop", [])


if __name__ == "__main__":
    unittest.main()
