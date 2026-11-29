#!/usr/bin/env python3
"""Guards for per-environment database timeouts (settings.json databaseTimeouts):
onboarding accepts whole seconds within bounds and refuses anything else, passes
them to configure-application-data.py, which sets them on the environment's role,
and an environment without the setting has them reset, so removing it takes the
limit away."""
import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts/lib"))
spec = importlib.util.spec_from_file_location("application_data", ROOT / "scripts/configure-application-data.py")
data = importlib.util.module_from_spec(spec)
spec.loader.exec_module(data)
from environment_onboarding import database_timeouts  # noqa: E402
from repository_onboarding import OnboardingError  # noqa: E402
PASSWORD = "p" * 40


class Settings(unittest.TestCase):
    def test_valid_settings_become_arguments(self):
        self.assertEqual([], database_timeouts(None))
        self.assertEqual(["--statement-timeout", "30", "--lock-timeout", "5"],
                         database_timeouts({"statementSeconds": 30, "lockSeconds": 5}))
        self.assertEqual(["--lock-timeout", "600"], database_timeouts({"lockSeconds": 600}))

    def test_invalid_settings_are_refused(self):
        for value in ({}, {"statementSeconds": 0}, {"statementSeconds": 3601}, {"lockSeconds": 601}, {"lockSeconds": 2.5},
                      {"lockSeconds": "5"}, {"statementSeconds": True}, {"idleSeconds": 5}, [30], "30"):
            with self.subTest(value), self.assertRaises(OnboardingError):
                database_timeouts(value)


class Role(unittest.TestCase):
    def sql(self, **timeouts):
        spec = {**data.identity("shop", "prod"), **timeouts}
        return data.database_sql(spec, PASSWORD, existing_role=True, existing_database=True)

    def test_timeouts_are_set_on_the_role(self):
        sql = self.sql(statementTimeout=30, lockTimeout=5)
        self.assertIn("ALTER ROLE shop_prod SET statement_timeout = '30s';", sql)
        self.assertIn("ALTER ROLE shop_prod SET lock_timeout = '5s';", sql)

    def test_no_setting_resets_them(self):
        sql = self.sql()
        self.assertIn("ALTER ROLE shop_prod RESET statement_timeout;", sql)
        self.assertIn("ALTER ROLE shop_prod RESET lock_timeout;", sql)
        self.assertIn("idle_in_transaction_session_timeout = '10min'", sql, "the fixed guard rails stay")

    def test_only_positive_whole_seconds_reach_sql(self):
        for bad in (0, -1, "30s; DROP ROLE admin", True):
            with self.subTest(bad), self.assertRaises(data.ServiceError):
                self.sql(statementTimeout=bad)



class PlatformPools(unittest.TestCase):
    """The platform's own services stay well inside the shared server's 100 connections."""
    def env(self, path, container):
        import yaml
        for document in yaml.safe_load_all((ROOT / path).read_text()):
            if document and document["kind"] in ("Deployment", "StatefulSet"):
                for item in document["spec"]["template"]["spec"]["containers"]:
                    if item["name"] == container:
                        return {e["name"]: e.get("value") for e in item.get("env", [])}
        raise AssertionError(f"{container} not found in {path}")

    def test_pool_caps(self):
        self.assertEqual("20", self.env("k8s/platform/keycloak.yaml", "keycloak")["KC_DB_POOL_MAX_SIZE"])
        self.assertEqual("15", self.env("k8s/platform/sonarqube.yaml", "sonarqube")["SONAR_JDBC_MAXACTIVE"])
        self.assertIn("printf 'db_maxconn = 8\\n'", (ROOT / "k8s/corp/odoo.yaml").read_text())


if __name__ == "__main__":
    unittest.main()
