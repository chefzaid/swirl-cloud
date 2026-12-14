#!/usr/bin/env python3
"""Guards for application mail (owner's decision, 2026-11-29: an in-cluster
relay with one login per application and a fixed sender). In prod an
application's Vault mail path holds a relay login that may send only as
<application>@<domain>; in int and uat it points at the mail catcher. The
relay's login Secret keeps every other application, refuses malformed entries,
maps each login to its own address and restarts the relay only on a change.
The relay admits signed-in clients only, from the production namespace only,
and the onboarding contract makes mail opt-in."""
import base64
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts/lib"))
spec = importlib.util.spec_from_file_location("application_data", ROOT / "scripts/configure-application-data.py")
data = importlib.util.module_from_spec(spec)
spec.loader.exec_module(data)
PASSWORD = "p" * 48


def stored(users):
    text = ",".join(f"{login}:{password}" for login, password in users.items())
    return {"metadata": {"resourceVersion": "3"}, "data": {"SMTPD_SASL_USERS": base64.b64encode(text.encode()).decode()}}


class Settings(unittest.TestCase):
    def test_prod_gets_a_relay_login_bound_to_its_own_address(self):
        settings = data.mail_settings(data.identity("shop", "prod"), "example.com", "internal.test")
        self.assertEqual({"host": "mail-relay.internal.test", "port": "587", "tls": "none",
                          "username": "shop@example.com", "from_address": "shop@example.com"}, settings)

    def test_int_and_uat_get_the_mail_catcher(self):
        for environment in ("int", "uat"):
            settings = data.mail_settings(data.identity("shop", environment), "example.com", "internal.test")
            self.assertEqual(("mailpit.internal.test", "1025", environment, ""),
                             (settings["host"], settings["port"], settings["username"], settings["password"]))

    def test_logins_are_parsed_and_malformed_ones_refused(self):
        self.assertEqual({}, data.mail_users(None))
        self.assertEqual({"shop@example.com": PASSWORD}, data.mail_users(stored({"shop@example.com": PASSWORD})))
        for broken in ({"shop@example.com": "short"}, {"Shop@example.com": PASSWORD}, {"shop": PASSWORD}):
            secret = stored(broken)
            with self.subTest(broken), self.assertRaisesRegex(data.ServiceError, "malformed"):
                data.mail_users(secret)
        duplicate = {"data": {"SMTPD_SASL_USERS": base64.b64encode(
            f"a@example.com:{PASSWORD},a@example.com:{'q' * 48}".encode()).decode()}}
        with self.assertRaisesRegex(data.ServiceError, "malformed"):
            data.mail_users(duplicate)

    def test_each_login_may_send_only_as_itself(self):
        secret = data.mail_secret({"shop@example.com": PASSWORD, "blog@example.com": "b" * 48}, {"metadata": {"resourceVersion": "9"}})
        self.assertEqual("9", secret["metadata"]["resourceVersion"], "concurrent changes are not lost")
        self.assertEqual("blog@example.com blog@example.com\nshop@example.com shop@example.com\n",
                         secret["stringData"]["sender_login_maps"])
        self.assertEqual(f"blog@example.com:{'b' * 48},shop@example.com:{PASSWORD}", secret["stringData"]["SMTPD_SASL_USERS"])


class Provisioning(unittest.TestCase):
    def run_provision(self, environment, current, vault=None):
        vault = dict(vault or {})
        applied, commands = [], []

        def kv_get(api, path):
            return (dict(vault[path]), 1) if path in vault else ({}, 0)

        def kv_write(api, path, value, version):
            vault[path] = dict(value)
        with patch.object(data.Services, "_kv_get", side_effect=kv_get), \
                patch.object(data.Services, "_kv_write", side_effect=kv_write), \
                patch.object(data, "kubectl", return_value=current), \
                patch.object(data, "apply", side_effect=applied.append), \
                patch.object(data, "run", side_effect=lambda args, payload=None: commands.append(args)):
            data.provision_mail(object(), data.identity("shop", environment), "example.com", "internal.test")
        return vault, applied, commands

    def test_a_new_production_login_keeps_the_others_and_restarts_the_relay(self):
        vault, applied, commands = self.run_provision("prod", stored({"blog@example.com": "b" * 48}))
        value = vault["apps/shop/prod/mail"]
        self.assertRegex(value["password"], r"^[A-Za-z0-9_-]{32,}$")
        users = applied[0]["stringData"]["SMTPD_SASL_USERS"]
        self.assertIn("blog@example.com:" + "b" * 48, users)
        self.assertIn(f"shop@example.com:{value['password']}", users)
        self.assertEqual([["kubectl", "-n", "infra", "rollout", "restart", "deployment/mail-relay"]], commands)

    def test_a_rerun_changes_nothing(self):
        existing = {**data.mail_settings(data.identity("shop", "prod"), "example.com", "internal.test"), "password": PASSWORD}
        _, applied, commands = self.run_provision("prod", stored({"shop@example.com": PASSWORD}),
                                                  {"apps/shop/prod/mail": existing})
        self.assertEqual(([], []), (applied, commands))

    def test_a_login_of_another_identity_is_refused(self):
        other = {**data.mail_settings(data.identity("shop", "prod"), "example.com", "internal.test"),
                 "username": "admin@example.com", "password": PASSWORD}
        with self.assertRaisesRegex(data.ServiceError, "another application"):
            self.run_provision("prod", {}, {"apps/shop/prod/mail": other})

    def test_int_writes_the_mail_catcher_and_never_touches_the_relay(self):
        vault, applied, commands = self.run_provision("int", stored({"blog@example.com": "b" * 48}))
        self.assertEqual("mailpit.internal.test", vault["apps/shop/int/mail"]["host"])
        self.assertEqual(([], []), (applied, commands))


class Removal(unittest.TestCase):
    def test_offboarding_removes_only_that_login(self):
        current = stored({"shop@example.com": PASSWORD, "shopping@example.com": "s" * 48})
        applied, commands = [], []
        with patch.object(data, "kubectl", return_value=current), patch.object(data, "apply", side_effect=applied.append), \
                patch.object(data, "run", side_effect=lambda args, payload=None: commands.append(args)):
            self.assertTrue(data.remove_mail("shop"))
        self.assertEqual("shopping@example.com:" + "s" * 48, applied[0]["stringData"]["SMTPD_SASL_USERS"])
        self.assertEqual("shopping@example.com shopping@example.com\n", applied[0]["stringData"]["sender_login_maps"])
        self.assertEqual(1, len(commands))
        with patch.object(data, "kubectl", return_value=stored({"blog@example.com": PASSWORD})), \
                patch.object(data, "apply") as untouched:
            self.assertFalse(data.remove_mail("shop"))
        untouched.assert_not_called()


class Relay(unittest.TestCase):
    def setUp(self):
        self.documents = {d["kind"]: d for d in yaml.safe_load_all((ROOT / "k8s/platform/mail-relay.yaml").read_text()) if d}
        self.pod = self.documents["Deployment"]["spec"]["template"]["spec"]
        container = self.pod["containers"][0]
        self.env = {item["name"]: item.get("value") for item in container["env"]}
        self.container = container

    def test_only_signed_in_clients_relay_and_only_as_themselves(self):
        self.assertEqual("127.0.0.0/8", self.env["POSTFIX_mynetworks"])
        self.assertEqual("permit_sasl_authenticated,reject", self.env["POSTFIX_smtpd_relay_restrictions"])
        self.assertTrue(self.env["POSTFIX_smtpd_sender_restrictions"].startswith("reject_sender_login_mismatch,"))
        self.assertTrue(self.env["POSTFIX_smtpd_sender_restrictions"].endswith(",reject"))
        self.assertEqual("encrypt", self.env["POSTFIX_smtp_tls_security_level"], "the upstream hop is always encrypted")
        self.assertEqual("__PUBLIC_DOMAIN__", self.env["ALLOWED_SENDER_DOMAINS"])
        maps = self.env["POSTFIX_smtpd_sender_login_maps"].removeprefix("texthash:")
        mount = next(m for m in self.container["volumeMounts"] if m["name"] == "users")["mountPath"]
        volume = next(v for v in self.pod["volumes"] if v["name"] == "users")["secret"]
        self.assertEqual(f"{mount}/sender_login_maps", maps)
        self.assertEqual("mail-relay-users", volume["secretName"])

    def test_only_the_production_namespace_reaches_it(self):
        policies = {d["metadata"]["name"]: d["spec"] for d in yaml.safe_load_all((ROOT / "k8s/platform/mail-relay.yaml").read_text())
                    if d and d["kind"] == "NetworkPolicy"}
        policy = policies["mail-relay"]
        self.assertEqual(["Ingress"], policy["policyTypes"])
        self.assertEqual([
            {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "apps"}}},
            {"namespaceSelector": {"matchLabels": {
                "swirl-cloud.io/application-workloads": "true",
                "swirl-cloud.io/application-environment": "prod",
            }}},
        ], policy["ingress"][0]["from"])
        self.assertEqual([{"protocol": "TCP", "port": 587}], policy["ingress"][0]["ports"])
        # It forwards outside the cluster only (its egress, tests/test-infra-egress.py).
        policy = policies["mail-relay-egress"]
        self.assertEqual(["Egress"], policy["policyTypes"])
        outside = policy["egress"][-1]["to"][0]["ipBlock"]
        self.assertEqual("0.0.0.0/0", outside["cidr"])
        self.assertIn("10.0.0.0/8", outside["except"])

    def test_hardened_and_pinned(self):
        self.assertFalse(self.pod["automountServiceAccountToken"])
        self.assertRegex(self.container["image"], r"@sha256:[0-9a-f]{64}$")
        context = self.container["securityContext"]
        self.assertFalse(context["allowPrivilegeEscalation"])
        self.assertEqual(["ALL"], context["capabilities"]["drop"])
        self.assertNotIn("SYS_ADMIN", context["capabilities"]["add"])
        self.assertIn("unset PLATFORM_MAIL_PASSWORD", self.container["command"][-1])

    def test_logs_via_postfix_postlogd_without_rsyslog(self):
        self.assertEqual("/dev/stdout", self.env.get("POSTFIX_maillog_file"))
        self.assertIn(r"\[program:rsyslog\]", self.container["command"][-1])
        self.assertIn("autostart = false", self.container["command"][-1])

    def test_exposes_prometheus_metrics_for_prometheus_only(self):
        ann = self.documents["Deployment"]["spec"]["template"]["metadata"]["annotations"]
        self.assertEqual("true", ann.get("prometheus.io/scrape"))
        self.assertEqual("9154", ann.get("prometheus.io/port"))
        policies = {d["metadata"]["name"]: d["spec"] for d in yaml.safe_load_all((ROOT / "k8s/platform/mail-relay.yaml").read_text())
                    if d and d["kind"] == "NetworkPolicy"}
        prom_rule = policies["mail-relay"]["ingress"][1]
        self.assertEqual([{"podSelector": {"matchLabels": {"app": "prometheus"}}}], prom_rule["from"])
        self.assertEqual([{"protocol": "TCP", "port": 9154}], prom_rule["ports"])


class Contract(unittest.TestCase):
    def test_mail_is_opt_in(self):
        from environment_onboarding import validate_declaration
        from repository_onboarding import OnboardingError
        base = {"inventory": "infra/deployment-environments.json", "settingsDirectory": "infra/environments",
                "defaultEnvironment": "int", "dataServices": ["postgres", "redis", "kafka"]}
        validate_declaration({"deployment": base})
        validate_declaration({"deployment": {**base, "mail": True}})
        validate_declaration({"deployment": {**base, "mail": False}})
        for value in ("yes", 1, None):
            with self.subTest(value), self.assertRaises(OnboardingError):
                validate_declaration({"deployment": {**base, "mail": value}})


if __name__ == "__main__":
    unittest.main()
