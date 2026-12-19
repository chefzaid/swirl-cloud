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

    def collect(self, status=200):
        calls = []

        from contextlib import contextmanager

        @contextmanager
        def session(base, password):
            calls.append(("session", base, password))

            def get(path):
                calls.append(("get", path))
                return status, self.USERS if path.startswith("/api/users/search") else self.ORG
            yield get
            calls.append(("signed out",))

        @contextmanager
        def forward(target, port):
            calls.append(("forward", target, port))
            yield "http://127.0.0.1:41234"
        secret = {"data": {"GF_SECURITY_ADMIN_PASSWORD": "czNjcmV0"}}
        now = review.datetime(2026, 11, 29, tzinfo=review.timezone.utc)
        with mock.patch.object(review, "kubectl_json", return_value=secret):
            return review.grafana(now, session=session, forward=forward), calls

    def test_roles_activity_and_local_accounts(self):
        identities, calls = self.collect()
        by_login = {i["identity"]: i for i in identities}
        self.assertEqual([("forward", "svc/grafana", 3000), ("session", "http://127.0.0.1:41234", "s3cret")], calls[:2],
                         "a sign-in session of admin with the password from its Secret")
        self.assertEqual(("signed out",), calls[-1])
        self.assertEqual("Admin, server administrator, local account", by_login["admin"]["access"])
        self.assertTrue(by_login["zaid"]["admin"])
        self.assertEqual("Viewer", by_login["old-viewer"]["access"])
        self.assertTrue(by_login["old-viewer"]["inactive"])
        self.assertEqual("", by_login["temp"]["last_activity"], "Grafana's 2013 placeholder is not an activity date")
        found = review.findings({"identities": identities, "argocd_admin_enabled": False, "keycloak_realms": {}})
        self.assertIn("Grafana organization: temp is a local Grafana account outside single sign-on; remove it or move the person to SSO.", found)
        self.assertFalse([f for f in found if "Grafana organization: admin " in f], "the break-glass admin is listed apart")
        self.assertTrue([f for f in found if "old-viewer has no recorded activity" in f])

    def test_a_refused_read_is_an_error_not_an_empty_list(self):
        with self.assertRaisesRegex(RuntimeError, "Grafana answered 403 to /api/users/search"):
            self.collect(status=403)

    def test_port_forward_reports_a_failed_start(self):
        process = mock.Mock()
        process.stdout.readline.return_value = "error: services \"grafana\" not found\n"
        with mock.patch.object(review.subprocess, "Popen", return_value=process), \
                mock.patch.object(review.select, "select", return_value=([process.stdout], [], [])):
            with self.assertRaisesRegex(RuntimeError, "did not start"):
                with review.port_forward("svc/grafana", 3000):
                    pass
        process.terminate.assert_called_once()


class GrafanaSession(unittest.TestCase):
    """Grafana refuses basic authentication: admin signs in through the login
    form, the session cookie carries the reads, and signing out revokes it."""

    class Opener:
        def __init__(self, login_status=200):
            self.requests, self.login_status = [], login_status

        def open(self, request, timeout):
            import email.message
            import io
            import urllib.error
            self.requests.append(request)
            headers = email.message.Message()
            path = request.full_url.split("41234", 1)[1]
            if path == "/login":
                if self.login_status != 200:
                    raise urllib.error.HTTPError(request.full_url, self.login_status, "Unauthorized", headers, io.BytesIO(b""))
                headers["Set-Cookie"] = "grafana_session=abc; Path=/; HttpOnly"
                headers["Set-Cookie"] = "grafana_session_expiry=1; Path=/"
                body = b'{"message":"Logged in"}'
            elif path == "/logout":
                headers["Location"] = "https://keycloak.example.com/logout"
                raise urllib.error.HTTPError(request.full_url, 302, "Found", headers, io.BytesIO(b""))
            elif path == "/api/missing":
                raise urllib.error.HTTPError(request.full_url, 404, "Not Found", headers, io.BytesIO(b""))
            else:
                body = b'{"users": []}'
            response = mock.MagicMock(status=200, headers=headers)
            response.read.return_value = body
            response.__enter__.return_value = response
            return response

    def test_signs_in_reads_with_the_cookie_and_signs_out(self):
        import json
        opener = self.Opener()
        with review.grafana_session.session("http://127.0.0.1:41234", "p'a\"ss", opener=opener) as get:
            self.assertEqual((200, {"users": []}), get("/api/users/search"))
            self.assertEqual((404, None), get("/api/missing"))
        login, read, _, logout = opener.requests
        self.assertEqual(("POST", {"user": "admin", "password": "p'a\"ss"}), (login.get_method(), json.loads(login.data)))
        self.assertIsNone(login.get_header("Authorization"), "no basic authentication")
        self.assertEqual("grafana_session=abc", read.get_header("Cookie"))
        self.assertEqual(("/logout", "grafana_session=abc"), (logout.selector, logout.get_header("Cookie")))

    def test_a_refused_sign_in_is_an_error(self):
        with self.assertRaisesRegex(RuntimeError, "refused the admin sign-in \\(HTTP 401\\)"):
            with review.grafana_session.session("http://127.0.0.1:41234", "wrong", opener=self.Opener(401)):
                pass

    def test_spreadsheet_safe_and_md_cell_neutralize_injection(self):
        self.assertEqual(review.spreadsheet_safe("=HYPERLINK(\"http://x\")"), "'=HYPERLINK(\"http://x\")")
        self.assertEqual(review.spreadsheet_safe(" +cmd|foo"), "' +cmd|foo")
        self.assertEqual(review.spreadsheet_safe("alice@example.com"), "alice@example.com")
        self.assertEqual(review.md_cell("a|b\nc"), "a/b c")


if __name__ == "__main__":
    unittest.main()
