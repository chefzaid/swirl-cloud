#!/usr/bin/env python3
"""Tests for live Support-Access K8s RBAC enforcement and token-scoped Auditor's Room portal (TODO §67 B)."""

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
import live_k8s_ops  # noqa: E402

SPEC = importlib.util.spec_from_file_location("cloud_api_aud_test", ROOT / "scripts/cloud-api.py")
cloud_api = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(cloud_api)


class LiveSupportRbacAndAuditorPortalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.plane = cp.CloudControlPlane(Path(self.tmp.name) / "cloud.db")
        self.rbs: dict[str, dict] = {}

        def mock_k8s_transport(method: str, path: str, body: dict | None, content_type: str | None) -> tuple[int, str]:
            if method == "POST" and path == "/apis/rbac.authorization.k8s.io/v1/namespaces/apps-int/rolebindings":
                name = body["metadata"]["name"]
                self.rbs[f"apps-int/{name}"] = body
                return 201, json.dumps(body)
            if method == "GET" and "/rolebindings/" in path:
                segs = path.split("/")
                key = f"{segs[5]}/{segs[7]}"
                if key in self.rbs:
                    return 200, json.dumps(self.rbs[key])
                return 404, json.dumps({"message": "not found"})
            if method == "DELETE" and "/rolebindings/" in path:
                segs = path.split("/")
                key = f"{segs[5]}/{segs[7]}"
                self.rbs.pop(key, None)
                return 200, json.dumps({"status": "Success"})
            return 404, json.dumps({"message": f"unhandled {method} {path}"})

        self.k8s = live_k8s_ops.LiveK8sClient(transport=mock_k8s_transport)
        self.tokens = {
            "admin-a": {"actor": "alice@example.eu", "role": "admin"},
            "admin-b": {"actor": "bob@example.eu", "role": "owner"},
            "dev": {"actor": "carol@example.eu", "role": "developer"},
        }
        handler = cloud_api.make_handler(self.plane, self.tokens, live_k8s=self.k8s)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.srv.server_port
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.plane.close()
        self.tmp.cleanup()

    def req(self, method: str, path: str, body: dict | None = None, token: str | None = "admin-a") -> tuple[int, dict]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if data is not None:
            headers["Content-Type"] = "application/json"
        r = Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=headers, method=method)
        try:
            with urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_support_access_approve_creates_and_revoke_deletes_live_rolebinding(self) -> None:
        code, created = self.req(
            "POST",
            "/v1/orgs/acme/support-access",
            {
                "vendor_engineer": "support-eng@vendor.example",
                "ticket_ref": "INC-901",
                "scope": "read-only-diagnostics",
                "ttl_minutes": 120,
            },
            token="admin-a",
        )
        self.assertEqual(201, code, created)
        gid = created["grant"]["id"]

        # Second admin approves -> creates real K8s RoleBinding referencing swirl-support-readonly
        code, approved = self.req(
            "POST", f"/v1/orgs/acme/support-access/{gid}/approve", {"namespace": "apps-int"}, token="admin-b"
        )
        self.assertEqual(200, code, approved)
        self.assertEqual(approved["live_rbac"]["role"], "swirl-support-readonly")
        self.assertEqual(approved["live_rbac"]["subject"], "support-eng@vendor.example")
        self.assertEqual(len(self.rbs), 1)

        # Revoke immediately deletes live RoleBinding
        code, revoked = self.req("POST", f"/v1/orgs/acme/support-access/{gid}/revoke", {}, token="admin-b")
        self.assertEqual(200, code, revoked)
        self.assertEqual(len(self.rbs), 0)
        self.assertEqual(len(revoked["live_rbac_revoked"]["deleted"]), 1)

    def test_token_scoped_auditor_portal_qa_and_revocation(self) -> None:
        # Developer cannot issue auditor tokens
        code, denied = self.req(
            "POST",
            "/v1/orgs/acme/auditor-room/tokens",
            {"label": "ISO Audit", "auditor_email": "auditor@firm.example"},
            token="dev",
        )
        self.assertEqual(403, code, denied)

        # Admin issues token
        code, issued = self.req(
            "POST",
            "/v1/orgs/acme/auditor-room/tokens",
            {"label": "ISO 27001 Audit", "auditor_email": "auditor@firm.example", "ttl_days": 7},
            token="admin-a",
        )
        self.assertEqual(201, code, issued)
        tok = issued["token"]["token"]
        tok_id = issued["token"]["id"]
        self.assertTrue(tok.startswith("swirl_aud_"))

        # Auditor token CANNOT access /v1/me
        code, no_me = self.req("GET", "/v1/me", token=tok)
        self.assertEqual(401, code, no_me)

        # Auditor accesses scoped read-only portal without SSO headers
        code, portal = self.req("GET", f"/v1/auditor-portal/{tok}", token=None)
        self.assertEqual(200, code, portal)
        self.assertTrue(portal["read_only"])
        self.assertEqual(portal["org_id"], "acme")
        self.assertGreaterEqual(portal["controls_count"], 20)

        # Auditor submits a Q&A question
        code, qres = self.req(
            "POST",
            f"/v1/auditor-portal/{tok}/questions",
            {"question": "Please confirm how Vault unseal keys are separated from off-site backups."},
            token=None,
        )
        self.assertEqual(201, code, qres)
        qid = qres["question"]["id"]

        # Admin answers the question
        code, ares = self.req(
            "POST",
            f"/v1/orgs/acme/auditor-room/qa/{qid}/answer",
            {"answer": "Vault unseal material stays in root-only host storage; see ADR 0040."},
            token="admin-a",
        )
        self.assertEqual(200, code, ares)

        # Auditor sees the persisted answer
        code, portal2 = self.req("GET", f"/v1/auditor-portal/{tok}", token=None)
        self.assertEqual(200, code, portal2)
        self.assertEqual(portal2["qa"][0]["answered_by"], "alice@example.eu")

        # Revoke token -> portal immediately returns 401
        code, rev = self.req("DELETE", f"/v1/orgs/acme/auditor-room/tokens/{tok_id}", token="admin-a")
        self.assertEqual(200, code, rev)

        code, blocked = self.req("GET", f"/v1/auditor-portal/{tok}", token=None)
        self.assertEqual(401, code, blocked)


if __name__ == "__main__":
    unittest.main()
