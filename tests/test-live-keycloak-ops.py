#!/usr/bin/env python3
"""Unit and HTTP API tests for Live Keycloak IAM Administration (TODO §63 / §67 B)."""

from __future__ import annotations

from http.server import ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_control_plane as cp  # noqa: E402
import live_keycloak_ops  # noqa: E402

SPEC = importlib.util.spec_from_file_location("cloud_api_kc_test", ROOT / "scripts/cloud-api.py")
cloud_api = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(cloud_api)


def make_mock_kc():
    users = {
        "11111111-1111-1111-1111-111111111111": {
            "id": "11111111-1111-1111-1111-111111111111",
            "username": "alice",
            "email": "alice@example.eu",
            "firstName": "Alice",
            "lastName": "Admin",
            "enabled": True,
            "emailVerified": True,
            "totp": True,
            "requiredActions": [],
        },
        "22222222-2222-2222-2222-222222222222": {
            "id": "22222222-2222-2222-2222-222222222222",
            "username": "bob",
            "email": "bob@example.eu",
            "firstName": "Bob",
            "lastName": "Dev",
            "enabled": True,
            "emailVerified": True,
            "totp": False,
            "requiredActions": [],
        },
        "99999999-9999-9999-9999-999999999999": {
            "id": "99999999-9999-9999-9999-999999999999",
            "username": "service-account-cloud-control-plane-iam",
            "enabled": True,
        },
    }
    groups = {
        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa": {"id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "name": "platform-admins", "path": "/platform-admins"},
        "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb": {"id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "name": "access-cloud-console", "path": "/access-cloud-console"},
    }
    memberships: dict[str, set[str]] = {
        "11111111-1111-1111-1111-111111111111": {"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"},
        "22222222-2222-2222-2222-222222222222": set(),
    }

    def transport(method: str, path: str, body: bytes | None, headers: dict[str, str]) -> tuple[int, str]:
        if method == "GET" and path.endswith("/.well-known/openid-configuration"):
            return 200, json.dumps({
                "issuer": "https://keycloak.example.eu/auth/realms/demo",
                "jwks_uri": "https://keycloak.example.eu/auth/realms/demo/protocol/openid-connect/certs",
                "id_token_signing_alg_values_supported": ["RS256", "ES256"],
            })
        if method == "GET" and path.endswith("/protocol/openid-connect/certs"):
            return 200, json.dumps({"keys": [{"kid": "kid-sig-1", "kty": "RSA", "alg": "RS256", "use": "sig"}]})
        if method == "POST" and path.endswith("/protocol/openid-connect/token"):
            return 200, json.dumps({"access_token": "kc-tok", "expires_in": 60})
        if headers.get("Authorization") != "Bearer kc-tok":
            return 401, json.dumps({"error": "unauthorized"})
        prefix = "/admin/realms/demo"
        sub = path[len(prefix):] if path.startswith(prefix) else path
        if method == "GET" and sub.startswith("/groups?"):
            return 200, json.dumps(list(groups.values()))
        if method == "GET" and sub.startswith("/groups/") and "/members" in sub:
            gid = sub.split("/")[2]
            mems = [users[uid] for uid, gset in memberships.items() if gid in gset]
            return 200, json.dumps(mems)
        if method == "GET" and sub.startswith("/groups/"):
            gid = sub.split("/")[2]
            return 200, json.dumps(groups[gid])
        if method == "GET" and sub.startswith("/users?username="):
            uname = sub.split("username=")[1].split("&")[0]
            return 200, json.dumps([u for u in users.values() if u["username"] == uname])
        if method == "GET" and sub.startswith("/users?email="):
            mail = sub.split("email=")[1].split("&")[0].replace("%40", "@")
            return 200, json.dumps([u for u in users.values() if (u.get("email") or "").lower() == mail.lower()])
        if method == "GET" and sub.startswith("/users?"):
            return 200, json.dumps(list(users.values()))
        if method == "POST" and sub == "/users":
            data = json.loads(body.decode("utf-8"))
            new_id = "33333333-3333-3333-3333-333333333333"
            users[new_id] = {"id": new_id, **data}
            memberships[new_id] = set()
            return 201, ""
        if sub.startswith("/users/"):
            segs = sub.split("/")
            uid = segs[2]
            if len(segs) == 3 and method == "GET":
                return 200, json.dumps(users[uid])
            if len(segs) == 3 and method == "PUT":
                users[uid].update(json.loads(body.decode("utf-8")))
                return 204, ""
            if len(segs) == 4 and segs[3].startswith("groups") and method == "GET":
                return 200, json.dumps([groups[g] for g in memberships.get(uid, set())])
            if len(segs) == 4 and segs[3] == "execute-actions-email" and method == "PUT":
                return 204, ""
            if len(segs) == 4 and segs[3] == "sessions" and method == "GET":
                return 200, json.dumps([{"id": "sess-1", "ipAddress": "10.0.0.9", "start": 1700000000000, "lastAccess": 1700000100000, "clients": {"c1": "cloud-console"}}])
            if len(segs) == 4 and segs[3] == "logout" and method == "POST":
                return 204, ""
            if len(segs) == 5 and segs[3] == "groups":
                gid = segs[4]
                if method == "PUT":
                    memberships.setdefault(uid, set()).add(gid)
                    return 204, ""
                if method == "DELETE":
                    memberships.setdefault(uid, set()).discard(gid)
                    return 204, ""
        return 404, json.dumps({"error": f"unhandled {method} {path}"})

    return live_keycloak_ops.LiveKeycloakClient(realm="demo", transport=transport), users, memberships


class LiveKeycloakOpsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.plane = cp.CloudControlPlane(Path(self.tmp.name) / "cloud.db")
        self.kc, self.users, self.memberships = make_mock_kc()
        self.tokens = {
            "admin-tok": {"actor": "alice@example.eu", "role": "admin"},
            "dev-tok": {"actor": "bob@example.eu", "role": "developer"},
        }
        handler = cloud_api.make_handler(self.plane, self.tokens, live_keycloak=self.kc)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.srv.server_port
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.plane.close()
        self.tmp.cleanup()

    def req(self, method: str, path: str, body: dict | None = None, token: str = "admin-tok") -> tuple[int, dict]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Authorization": f"Bearer {token}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        r = Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=headers, method=method)
        try:
            with urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_iam_admin_lifecycle_and_self_lockout_guards(self) -> None:
        code, me = self.req("GET", "/v1/me")
        self.assertEqual(200, code)
        self.assertTrue(me["live_keycloak"])

        # Non-admins cannot access IAM admin routes
        code, denied = self.req("GET", "/v1/live/iam/users", token="dev-tok")
        self.assertEqual(403, code, denied)

        # List users filters out service-account-*
        code, ul = self.req("GET", "/v1/live/iam/users")
        self.assertEqual(200, code, ul)
        self.assertEqual([u["username"] for u in ul["users"]], ["alice", "bob"])

        # List groups includes member counts
        code, gl = self.req("GET", "/v1/live/iam/groups")
        self.assertEqual(200, code, gl)
        self.assertEqual(len(gl["groups"]), 2)

        # Invite user with group & TOTP
        code, inv = self.req(
            "POST",
            "/v1/live/iam/users",
            {
                "username": "carol",
                "email": "carol@example.eu",
                "firstName": "Carol",
                "lastName": "Ops",
                "groupIds": ["bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"],
                "requireTotp": True,
            },
        )
        self.assertEqual(201, code, inv)
        self.assertEqual(inv["username"], "carol")
        self.assertIn("CONFIGURE_TOTP", inv["requiredActions"])
        self.assertTrue(inv["emailSent"])

        # Self-disable is refused; disabling bob succeeds
        code, self_dis = self.req("POST", "/v1/live/iam/users/11111111-1111-1111-1111-111111111111/enabled", {"enabled": False})
        self.assertEqual(403, code, self_dis)

        code, bob_dis = self.req("POST", "/v1/live/iam/users/22222222-2222-2222-2222-222222222222/enabled", {"enabled": False})
        self.assertEqual(200, code, bob_dis)
        self.assertFalse(bob_dis["enabled"])

        # Removing self from platform-admins is refused; adding/removing bob from access-cloud-console succeeds
        code, self_rm = self.req("DELETE", "/v1/live/iam/users/11111111-1111-1111-1111-111111111111/groups/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
        self.assertEqual(403, code, self_rm)

        code, add_g = self.req("PUT", "/v1/live/iam/users/22222222-2222-2222-2222-222222222222/groups/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", {})
        self.assertEqual(200, code, add_g)
        self.assertTrue(add_g["member"])

        code, act = self.req("POST", "/v1/live/iam/users/22222222-2222-2222-2222-222222222222/actions", {"actions": ["UPDATE_PASSWORD", "CONFIGURE_TOTP"]})
        self.assertEqual(200, code, act)
        self.assertIn("UPDATE_PASSWORD", act["requiredActions"])

        # OIDC discovery & JWKS status (available to authenticated users, zero private keys)
        code, oidc = self.req("GET", "/v1/live/iam/oidc-status", token="dev-tok")
        self.assertEqual(200, code, oidc)
        self.assertEqual(oidc["signingKeyCount"], 1)
        self.assertEqual(oidc["keys"][0]["kid"], "kid-sig-1")

        # User active SSO sessions & 1-click force logout (refuses self-logout, revokes bob)
        code, sess = self.req("GET", "/v1/live/iam/users/22222222-2222-2222-2222-222222222222/sessions")
        self.assertEqual(200, code, sess)
        self.assertEqual(sess["count"], 1)
        self.assertEqual(sess["sessions"][0]["clients"], ["cloud-console"])

        code, self_lo = self.req("POST", "/v1/live/iam/users/11111111-1111-1111-1111-111111111111/logout", {})
        self.assertEqual(403, code, self_lo)
        code, bob_lo = self.req("POST", "/v1/live/iam/users/22222222-2222-2222-2222-222222222222/logout", {})
        self.assertEqual(200, code, bob_lo)
        self.assertTrue(bob_lo["sessionsRevoked"])

        # JML live offboarding: refuses self-offboard & confirm mismatch; offboards bob cleanly
        code, self_off = self.req("POST", "/v1/live/jml/offboard", {"email": "alice@example.eu", "confirm_email": "alice@example.eu"})
        self.assertEqual(403, code, self_off)

        code, bad_conf = self.req("POST", "/v1/live/jml/offboard", {"email": "bob@example.eu", "confirm_email": "wrong"})
        self.assertEqual(400, code, bad_conf)

        code, off = self.req("POST", "/v1/live/jml/offboard", {"email": "bob@example.eu", "confirm_email": "bob@example.eu"})
        self.assertEqual(200, code, off)
        self.assertTrue(off["keycloak"]["disabled"])
        self.assertTrue(off["keycloak"]["sessionsRevoked"])
        self.assertEqual(off["keycloak"]["removedGroups"], ["access-cloud-console"])

    def test_keycloak_reconciler_client_is_least_privilege(self) -> None:
        sso = (ROOT / "k8s/platform/keycloak-sso.yaml").read_text(encoding="utf-8")
        idx = sso.index("clientId=cloud-control-plane-iam")
        snippet = sso[idx:idx + 1400]
        self.assertIn("view-users manage-users query-users query-groups", snippet)
        self.assertNotIn("realm-admin", snippet)

        # Master realm and non-HTTP(S) URLs must be rejected at client initialization
        with self.assertRaises(live_keycloak_ops.LiveKeycloakError):
            live_keycloak_ops.LiveKeycloakClient(realm="master")
        with self.assertRaises(live_keycloak_ops.LiveKeycloakError):
            live_keycloak_ops.LiveKeycloakClient(base_url="file:///etc/passwd", realm="demo")
        # Self-lockout guard also matches by username (not only email)
        with self.assertRaises(live_keycloak_ops.LiveKeycloakError):
            self.kc.set_user_enabled("11111111-1111-1111-1111-111111111111", False, actor_email="alice")
        with self.assertRaises(live_keycloak_ops.LiveKeycloakError):
            self.kc.offboard_user_by_email("bad@email\r\nX-Injected: 1")
        with self.assertRaises(live_keycloak_ops.LiveKeycloakError):
            self.kc.set_user_enabled("22222222-2222-2222-2222-222222222222", "false")  # type: ignore[arg-type]
        with self.assertRaises(live_keycloak_ops.LiveKeycloakError):
            self.kc.set_user_group("22222222-2222-2222-2222-222222222222", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", member="false")  # type: ignore[arg-type]
        with self.assertRaises(live_keycloak_ops.LiveKeycloakError):
            self.kc.trigger_user_actions("22222222-2222-2222-2222-222222222222", "UPDATE_PASSWORD")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
