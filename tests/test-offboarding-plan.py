#!/usr/bin/env python3
"""Guards for the offboarding plan: it lists what each source holds for the
application, reports a source it cannot read instead of stopping, and only
matches the application's own names."""
import importlib.util
from pathlib import Path
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("plan", ROOT / "scripts/offboarding-plan.py")
plan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plan)

APPS = {"items": [
    {"metadata": {"name": "shop-prod"}, "spec": {"source": {"repoURL": "https://gitlab.example.com/acme/shop.git"}, "destination": {"namespace": "apps-shop-prod"}}},
    {"metadata": {"name": "shopping-int"}, "spec": {"source": {"repoURL": "https://gitlab.example.com/acme/shopping.git"}, "destination": {"namespace": "apps-shopping-int"}}},
    {"metadata": {"name": "swirl-cloud"}, "spec": {"source": {"repoURL": "https://gitlab.example.com/acme/swirl-cloud.git"}, "destination": {"namespace": "infra"}}}]}


class OffboardingPlan(unittest.TestCase):
    def test_applications_match_only_the_application(self):
        with mock.patch.object(plan, "kubectl_json", return_value=APPS):
            self.assertEqual(["shop-prod"], [a["name"] for a in plan.applications("shop")])

    def test_a_failing_source_is_listed_not_fatal(self):
        def broken(app):
            raise RuntimeError("Kafka is not running")
        sources = {"applications": lambda app: [{"name": "shop-prod", "namespace": "apps-shop-prod", "repository": "r"}],
                   "namespaced": lambda namespaces, app: (["shop.example.com"], ["apps-shop-prod/data (5Gi)"], ["apps/shop/prod/database"]),
                   "postgres": lambda app: ["database shop_prod", "role shop_prod"], "kafka": broken,
                   "mail": lambda app: ["login shop@example.com"], "keycloak": lambda app: ["staff: shop-prod"],
                   "alerts": lambda app: ["ConfigMap infra/application-alerts-shop (2 rules)"]}
        result = plan.plan("shop", sources)
        self.assertEqual(["Kafka: Kafka is not running"], result["not_checked"])
        text = plan.render(result)
        for expected in ("- shop.example.com", "- apps/shop/prod/database", "- role shop_prod", "- staff: shop-prod", "## Not checked",
                         "- login shop@example.com", "--remove-mail", "- ConfigMap infra/application-alerts-shop (2 rules)",
                         "delete configmap application-alerts-shop"):
            self.assertIn(expected, text)
        self.assertIn("Read-only inventory; nothing was changed.", text)

    def test_mail_logins_match_only_the_application(self):
        import base64
        users = "shop@example.com:" + "a" * 40 + ",shopping@example.com:" + "b" * 40
        secret = '{"data": {"SMTPD_SASL_USERS": "%s"}}' % base64.b64encode(users.encode()).decode()
        with mock.patch.object(plan, "run", return_value=secret):
            self.assertEqual(["login shop@example.com"], plan.mail_logins("shop"))
        with mock.patch.object(plan, "run", return_value=""):
            self.assertEqual([], plan.mail_logins("shop"), "no relay Secret yet")

    def test_alert_rules_are_the_applications_own_configmap(self):
        rules = '{"data": {"shop.yaml": "groups:\\n- name: x\\n  rules:\\n  - alert: A\\n  - alert: B\\n"}}'
        with mock.patch.object(plan, "run", return_value=rules) as run:
            self.assertEqual(["ConfigMap infra/application-alerts-shop (2 rules)"], plan.alert_rules("shop"))
        self.assertIn("application-alerts-shop", run.call_args.args)
        with mock.patch.object(plan, "run", return_value=""):
            self.assertEqual([], plan.alert_rules("shop"), "no rules published")

    def test_postgres_prefix_matches_underscores_literally(self):
        captured = {}
        def run(*command, stdin=None):
            if command[0] == "bash":
                return "postgres-abc\n"
            captured["sql"] = stdin
            return "role shop_prod\n"
        with mock.patch.object(plan, "run", side_effect=run):
            self.assertEqual(["role shop_prod"], plan.postgres("shop"))
        self.assertIn("LIKE 'shop\\_%' ESCAPE '\\'", captured["sql"])

    def test_mongodb_matches_only_application_databases_and_users(self):
        payload = '{"dbs":["admin","config","local","shop_prod","shopping_prod"],"users":[{"user":"admin","db":"admin"},{"user":"shop_prod","db":"shop_prod"},{"user":"shopping_prod","db":"shopping_prod"}]}'
        with mock.patch.object(plan, "run", side_effect=["deployment.apps/mongodb\n", payload]):
            self.assertEqual(["database shop_prod", "user shop_prod (db shop_prod)"], plan.mongodb("shop"))
        with mock.patch.object(plan, "run", return_value=""):
            self.assertEqual([], plan.mongodb("shop"))

    def test_redis_users_extract_usernames_and_prefixes_without_hashes(self):
        import base64
        acl = "\n".join([
            "user default on #" + "0" * 64 + " ~* &* +@all",
            "user shop_prod on #" + "a" * 64 + " ~shop:prod:* resetchannels -@all +get",
            "user shopping_prod on #" + "b" * 64 + " ~shopping:prod:* resetchannels -@all +get",
        ])
        secret = '{"data": {"users.acl": "%s"}}' % base64.b64encode(acl.encode()).decode()
        with mock.patch.object(plan, "run", return_value=secret):
            result = plan.redis_users("shop")
        self.assertEqual(["user shop_prod (~shop:prod:*)"], result)
        self.assertNotIn("a" * 64, " ".join(result))

    def test_vulnerability_exceptions_and_registry_projects(self):
        import json
        cm = json.dumps({"data": {"exceptions.json": json.dumps({"exceptions": [
            {"image": "acme/shop/web", "vulnerability": "CVE-2026-0001", "expires": "2027-03-01"},
            {"image": "acme/shopping/web", "vulnerability": "CVE-2026-0002", "expires": "2027-03-01"},
            {"image": "host/node-01", "vulnerability": "CVE-2026-0003", "expires": "2027-03-01"},
        ]})}})
        with mock.patch.object(plan, "run", return_value=cm):
            self.assertEqual(["acme/shop/web CVE-2026-0001 (expires 2027-03-01)"], plan.vulnerability_exceptions("shop"))
        self.assertEqual(
            ["acme/shop"],
            plan.registry_projects([{"repository": "https://gitlab.example.com/acme/shop.git"}]),
        )

    def test_shared_env_namespaces_isolate_sibling_apps_and_mongosh_avoids_argv_password(self):
        def fake_kctl(*args):
            if args == ("-n", "apps-int", "get", "ingress"):
                return {"items": [
                    {"metadata": {"name": "shop-ingress"}, "spec": {"rules": [{"host": "shop-int.example.com"}]}},
                    {"metadata": {"name": "other-ingress"}, "spec": {"rules": [{"host": "other-int.example.com"}]}},
                ]}
            if args == ("-n", "apps-int", "get", "pvc"):
                return {"items": [
                    {"metadata": {"name": "shop-data"}, "spec": {"resources": {"requests": {"storage": "5Gi"}}}},
                    {"metadata": {"name": "other-data"}, "spec": {"resources": {"requests": {"storage": "5Gi"}}}},
                ]}
            if args == ("-n", "apps-int", "get", "externalsecrets.external-secrets.io"):
                return {"items": [
                    {"spec": {"data": [{"remoteRef": {"key": "apps/shop/int/database"}}]}},
                    {"spec": {"data": [{"remoteRef": {"key": "apps/other/int/database"}}]}},
                ]}
            raise AssertionError(f"unexpected kubectl_json args: {args}")

        with mock.patch.object(plan, "kubectl_json", side_effect=fake_kctl):
            hosts, claims, vault = plan.namespaced({"apps-int"}, "shop")
        self.assertEqual(["shop-int.example.com"], hosts)
        self.assertEqual(["apps-int/shop-data (5Gi)"], claims)
        self.assertEqual(["apps/shop/int/database"], vault)

        captured_cmds = []

        def fake_run(*command, stdin=None):
            captured_cmds.append(command)
            if "get" in command:
                return "deployment.apps/mongodb\n"
            return '{"dbs":["admin","shop_int"],"users":[]}'

        with mock.patch.object(plan, "run", side_effect=fake_run):
            self.assertEqual(["database shop_int"], plan.mongodb("shop"))
        mongosh_cmd = " ".join(captured_cmds[-1])
        self.assertNotIn("-p ", mongosh_cmd)
        self.assertIn("process.env.MONGO_INITDB_ROOT_PASSWORD", mongosh_cmd)

    def test_mariadb_matches_only_application_and_avoids_argv_password(self):
        captured = []

        def fake_run(*command, stdin=None):
            captured.append((command, stdin))
            if "get" in command:
                return "deployment.apps/mariadb\n"
            return "database shop_prod\ndatabase shopping_prod\nuser shop_prod\nuser shopping_prod\n"

        with mock.patch.object(plan, "run", side_effect=fake_run):
            self.assertEqual(["database shop_prod", "user shop_prod"], plan.mariadb("shop"))
        cmd = " ".join(captured[-1][0])
        self.assertIn("MYSQL_PWD=", cmd)
        self.assertNotIn(" -p", cmd)
        with mock.patch.object(plan, "run", return_value=""):
            self.assertEqual([], plan.mariadb("shop"))

    def test_kafka_skips_cleanly_when_not_deployed_and_matches_app_principals_and_topics(self):
        with mock.patch.object(plan, "run", return_value=""):
            self.assertEqual([], plan.kafka("shop"))
        users_out = "SCRAM credential configs for user-principal 'shop_prod' are ...\nSCRAM credential configs for user-principal 'shopping_prod' are ...\n"
        topics_out = "shop.orders\nshopping.orders\n"
        with mock.patch.object(plan, "run", side_effect=["pod/kafka-0\n", users_out, topics_out]):
            self.assertEqual(["user shop_prod", "topic shop.orders"], plan.kafka("shop"))


if __name__ == "__main__":
    unittest.main()
