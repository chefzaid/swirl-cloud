#!/usr/bin/env python3
"""Guards for the access review's Vault sign-in roles: OIDC roles show the
groups they admit and Kubernetes roles their service accounts, with policies,
and an OIDC role open to any account of the realm is a finding."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("review", ROOT / "scripts/access-review.py")
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)
OUTPUT = "\n".join([
    "##ROLE oidc platform-admin", '{"data":{"bound_claims":{"groups":"platform-admins"},"token_policies":["platform-admin"]}}',
    "##ROLE oidc loose", '{"data":{"token_policies":["default"]}}',
    "##ROLE kubernetes external-secrets-role",
    '{"data":{"bound_service_account_namespaces":["infra"],"bound_service_account_names":["external-secrets"],"token_policies":["external-secrets"]}}'])


class VaultRoles(unittest.TestCase):
    def test_roles_and_findings(self):
        with mock.patch.object(review.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="token\n")), \
                mock.patch.object(review, "run", side_effect=["vault-0\n", OUTPUT]) as calls:
            roles = review.vault_roles()
        self.assertEqual("token\n", calls.call_args_list[1].kwargs["stdin"])
        self.assertEqual([("oidc", "platform-admin", "groups=platform-admins", ["platform-admin"]),
                          ("oidc", "loose", "any account of the realm", ["default"]),
                          ("kubernetes", "external-secrets-role", "infra/external-secrets", ["external-secrets"])],
                         [(r["mount"], r["role"], r["admits"], r["policies"]) for r in roles])
        found = review.findings({"identities": [], "argocd_admin_enabled": False, "keycloak_realms": {}, "vault_roles": roles,
                                 "gitlab_requires_2fa": True})
        self.assertEqual(["Vault OIDC role loose grants default to any account of the realm; bind it to a group."], found)



class GrafanaAccounts(unittest.TestCase):
    USERS = {"users": [
        {"id": 1, "login": "admin", "email": "admin@localhost", "isAdmin": True, "isDisabled": False,
         "lastSeenAt": "2026-11-20T10:00:00Z", "authLabels": []},
        {"id": 2, "login": "zaid", "email": "zaid@example.com", "isAdmin": False, "isDisabled": False,
         "lastSeenAt": "2026-11-28T09:00:00Z", "authLabels": ["Generic OAuth"]},
        {"id": 3, "login": "old-viewer", "email": "", "isAdmin": False, "isDisabled": False,
         "lastSeenAt": "2026-01-02T00:00:00Z", "authLabels": ["Generic OAuth"]},
        {"id": 4, "login": "temp", "email": "", "isAdmin": False, "isDisabled": False,
         "lastSeenAt": "2013-01-01T00:00:00Z", "authLabels": []}]}
    ORG = [{"userId": 1, "role": "Admin"}, {"userId": 2, "role": "Admin"}, {"userId": 3, "role": "Viewer"},
           {"userId": 4, "role": "Editor"}]

    def collect(self):
        calls = []

        def get(base, path, password):
            calls.append((base, path, password))
            return self.USERS if path.startswith("/api/users/search") else self.ORG

        from contextlib import contextmanager

        @contextmanager
        def forward(target, port):
            calls.append(("forward", target, port))
            yield "http://127.0.0.1:41234"
        secret = {"data": {"GF_SECURITY_ADMIN_PASSWORD": "czNjcmV0"}}
        now = review.datetime(2026, 11, 29, tzinfo=review.timezone.utc)
        with mock.patch.object(review, "kubectl_json", return_value=secret):
            return review.grafana(now, get=get, forward=forward), calls

    def test_roles_activity_and_local_accounts(self):
        identities, calls = self.collect()
        by_login = {i["identity"]: i for i in identities}
        self.assertEqual(("forward", "svc/grafana", 3000), calls[0])
        self.assertEqual({"s3cret"}, {c[2] for c in calls[1:]}, "the admin password from its Secret")
        self.assertEqual("Admin, server administrator, local account", by_login["admin"]["access"])
        self.assertTrue(by_login["zaid"]["admin"])
        self.assertEqual("Viewer", by_login["old-viewer"]["access"])
        self.assertTrue(by_login["old-viewer"]["inactive"])
        self.assertEqual("", by_login["temp"]["last_activity"], "Grafana's 2013 placeholder is not an activity date")
        found = review.findings({"identities": identities, "argocd_admin_enabled": False, "keycloak_realms": {}})
        self.assertIn("Grafana organization: temp is a local Grafana account outside single sign-on; remove it or move the person to SSO.", found)
        self.assertFalse([f for f in found if "Grafana organization: admin " in f], "the break-glass admin is listed apart")
        self.assertTrue([f for f in found if "old-viewer has no recorded activity" in f])

    def test_port_forward_reports_a_failed_start(self):
        process = mock.Mock()
        process.stdout.readline.return_value = "error: services \"grafana\" not found\n"
        with mock.patch.object(review.subprocess, "Popen", return_value=process), \
                mock.patch.object(review.select, "select", return_value=([process.stdout], [], [])):
            with self.assertRaisesRegex(RuntimeError, "did not start"):
                with review.port_forward("svc/grafana", 3000):
                    pass
        process.terminate.assert_called_once()


if __name__ == "__main__":
    unittest.main()
