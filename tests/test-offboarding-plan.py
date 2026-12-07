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


if __name__ == "__main__":
    unittest.main()
