#!/usr/bin/env python3
"""Unit and HTTP API tests for Live Vault KV v2 write-only secrets & live webhook delivery (TODO §67 B)."""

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
import deployment_webhooks  # noqa: E402
import live_vault_ops  # noqa: E402

SPEC = importlib.util.spec_from_file_location("cloud_api_vault_test", ROOT / "scripts/cloud-api.py")
cloud_api = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(cloud_api)


def make_mock_vault():
    store: dict[str, dict] = {}
    meta: dict[str, dict] = {}
    calls: list[tuple[str, str]] = []

    def transport(method: str, path: str, body: dict | None, headers: dict[str, str]) -> tuple[int, str]:
        calls.append((method, path))
        if method == "POST" and path == "/v1/auth/kubernetes/login":
            return 200, json.dumps({"auth": {"client_token": "s.mock-token", "lease_duration": 300}})
        if headers.get("X-Vault-Token") != "s.mock-token":
            return 403, json.dumps({"errors": ["permission denied"]})
        if path.startswith("/v1/secret/data/"):
            key = path[len("/v1/secret/data/"):]
            if method == "GET":
                # Simulate strict write-only policy!
                return 403, json.dumps({"errors": ["permission denied: write-only policy"]})
            if method == "PATCH":
                if key not in store:
                    return 404, json.dumps({"errors": []})
                store[key].update((body or {}).get("data") or {})
                ver = meta[key]["current_version"] + 1
                meta[key]["current_version"] = ver
                meta[key]["updated_time"] = "2026-12-14T15:30:00Z"
                return 200, json.dumps({"data": {"version": ver}})
            if method == "POST":
                store[key] = dict((body or {}).get("data") or {})
                ver = meta.get(key, {}).get("current_version", 0) + 1
                meta[key] = {
                    "current_version": ver,
                    "created_time": "2026-12-14T15:30:00Z",
                    "updated_time": "2026-12-14T15:30:00Z",
                    "custom_metadata": meta.get(key, {}).get("custom_metadata", {}),
                }
                return 200, json.dumps({"data": {"version": ver}})
        if path.startswith("/v1/secret/metadata/"):
            key = path[len("/v1/secret/metadata/"):]
            if method == "LIST":
                prefix = key.rstrip("/") + "/"
                found = sorted({k[len(prefix):].split("/")[0] for k in meta if k.startswith(prefix)})
                if not found:
                    return 404, json.dumps({"errors": []})
                return 200, json.dumps({"data": {"keys": found}})
            if method == "GET":
                if key not in meta:
                    return 404, json.dumps({"errors": []})
                return 200, json.dumps({"data": meta[key]})
            if method == "POST":
                if key not in meta:
                    return 404, json.dumps({"errors": []})
                meta[key]["custom_metadata"] = dict((body or {}).get("custom_metadata") or {})
                return 204, ""
            if method == "DELETE":
                store.pop(key, None)
                meta.pop(key, None)
                return 204, ""
        return 404, json.dumps({"errors": [f"unhandled {method} {path}"]})

    return live_vault_ops.LiveVaultClient(transport=transport), store, calls


class LiveVaultAndWebhooksTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.plane = cp.CloudControlPlane(Path(self.tmp.name) / "cloud.db")
        self.vault, self.vault_store, self.vault_calls = make_mock_vault()
        self.webhook_hits: list[tuple[str, bytes, dict[str, str]]] = []

        def mock_wh_transport(url: str, body: bytes, headers: dict[str, str]) -> tuple[int, str]:
            self.webhook_hits.append((url, body, headers))
            return 202, '{"received":true}'

        self.tokens = {
            "admin-tok": {"actor": "alice@example.eu", "role": "admin"},
            "dev-tok": {"actor": "bob@example.eu", "role": "developer"},
            "viewer-tok": {"actor": "eve@example.eu", "role": "viewer"},
        }
        handler = cloud_api.make_handler(
            self.plane,
            self.tokens,
            live_vault=self.vault,
            webhook_transport=mock_wh_transport,
        )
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
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_live_vault_write_only_rbac_and_audit(self) -> None:
        code, me = self.req("GET", "/v1/me")
        self.assertEqual(200, code)
        self.assertTrue(me["live_vault"])

        # Developer writes int secret via dotenv_text; plaintext never returned or logged in audit
        secret_val = "super-sensitive-token-999"
        code, w1 = self.req(
            "POST",
            "/v1/live/vault/apps/demo-app/int",
            {"subkey": "app", "dotenv_text": f"API_KEY={secret_val}\nDB_EXTRA=hello\n"},
            token="dev-tok",
        )
        self.assertEqual(200, code, w1)
        self.assertEqual(w1["version"], 1)
        self.assertEqual(w1["writtenKeys"], ["API_KEY", "DB_EXTRA"])
        self.assertFalse(w1["plaintextReturned"])
        self.assertNotIn(secret_val, json.dumps(w1))
        self.assertEqual(self.vault_store["apps/demo-app/int/app"]["API_KEY"], secret_val)

        # Metadata read returns key names & version but NEVER plaintext values
        code, m1 = self.req("GET", "/v1/live/vault/apps/demo-app/int?subkey=app", token="viewer-tok")
        self.assertEqual(200, code, m1)
        self.assertTrue(m1["metadata"]["exists"])
        self.assertEqual(m1["metadata"]["managedKeys"], ["API_KEY", "DB_EXTRA"])
        self.assertFalse(m1["metadata"]["plaintextReadable"])
        self.assertNotIn(secret_val, json.dumps(m1))

        # Patch adds a 3rd key without reading existing values (PATCH on KV v2)
        code, w2 = self.req(
            "POST",
            "/v1/live/vault/apps/demo-app/int",
            {"subkey": "app", "secrets": {"STRIPE_KEY": "sk_live_test"}, "patch": True},
            token="dev-tok",
        )
        self.assertEqual(200, code, w2)
        self.assertEqual(w2["version"], 2)
        self.assertEqual(w2["managedKeys"], ["API_KEY", "DB_EXTRA", "STRIPE_KEY"])

        # Developer CANNOT write prod secrets or delete paths
        code, denied_prod = self.req(
            "POST", "/v1/live/vault/apps/demo-app/prod", {"secrets": {"A": "B"}}, token="dev-tok"
        )
        self.assertEqual(403, code, denied_prod)

        code, denied_del = self.req("DELETE", "/v1/live/vault/apps/demo-app/int/app", token="dev-tok")
        self.assertEqual(403, code, denied_del)

        # Admin can delete path cleanly
        code, ok_del = self.req("DELETE", "/v1/live/vault/apps/demo-app/int/app", token="admin-tok")
        self.assertEqual(200, code, ok_del)
        self.assertTrue(ok_del["deleted"])

        # Verify audit_events never recorded secret plaintext
        rows = self.plane.conn.execute("SELECT before_json, after_json, reason FROM audit_events").fetchall()
        all_audit = " ".join(f"{r[0]} {r[1]} {r[2]}" for r in rows)
        self.assertNotIn(secret_val, all_audit)
        self.assertIn("API_KEY", all_audit)

    def test_live_webhook_delivery_and_history(self) -> None:
        code, created = self.req(
            "POST",
            "/v1/projects/acme/web/webhooks",
            {
                "name": "ci-hook",
                "url": "https://hooks.example.eu/swirl",
                "secret": "a-very-strong-signing-secret-1234",
                "environments": ["int", "prod"],
            },
        )
        self.assertEqual(201, code, created)
        wh_id = created["webhook"]["id"]

        code, res = self.req(
            "POST",
            f"/v1/projects/acme/web/webhooks/{wh_id}/test",
            {"live": True, "signing_secret": "a-very-strong-signing-secret-1234", "event": "deployment.succeeded"},
        )
        self.assertEqual(200, code, res)
        self.assertTrue(res["live"])
        self.assertTrue(res["delivery"]["ok"])
        self.assertEqual(res["delivery"]["http_status"], 202)
        self.assertEqual(len(self.webhook_hits), 1)
        url, raw_body, hdrs = self.webhook_hits[0]
        self.assertEqual(url, "https://hooks.example.eu/swirl")
        self.assertTrue(
            deployment_webhooks.verify_signature(
                raw_body, "a-very-strong-signing-secret-1234", hdrs["X-Swirl-Signature-256"]
            )
        )

        code, hist = self.req("GET", f"/v1/projects/acme/web/webhooks/{wh_id}/deliveries")
        self.assertEqual(200, code, hist)
        self.assertEqual(len(hist["items"]), 1)
        self.assertEqual(hist["items"][0]["http_status"], 202)

    def test_vault_policy_and_template_enforce_write_only(self) -> None:
        cfg_sh = (ROOT / "scripts/configure-vault.sh").read_text(encoding="utf-8")
        self.assertIn("policy write cloud-control-plane-apps-kv", cfg_sh)
        idx = cfg_sh.index("policy write cloud-control-plane-apps-kv")
        snippet = cfg_sh[idx:idx + 450]
        self.assertIn('path "secret/data/apps/*"', snippet)
        self.assertNotIn('"read"', snippet.split('path "secret/metadata/apps/*"')[0])
        self.assertIn("auth/kubernetes/role/cloud-control-plane", cfg_sh)

        tpl = (ROOT / "k8s/templates/cloud-control-plane.yaml").read_text(encoding="utf-8")
        self.assertIn("VAULT_ADDR", tpl)
        self.assertIn("audience: vault", tpl)
        self.assertIn("/var/run/secrets/vault", tpl)
        # HYOK Transit policy grants lifecycle/config ONLY (NEVER export or decrypt)
        full_policy = cfg_sh[idx:idx + 650]
        self.assertIn('path "transit/keys/hyok-*"', full_policy)
        self.assertNotIn("transit/export", full_policy)
        self.assertNotIn("transit/decrypt", full_policy)

    def test_live_hyok_vault_transit_kill_switch_and_restore(self) -> None:
        keys: dict[str, dict] = {}

        def fake_transport(method: str, path: str, body, headers):
            if path == "/v1/auth/kubernetes/login":
                return 200, json.dumps({"auth": {"client_token": "vt-hyok", "lease_duration": 300}})
            if path == "/v1/transit/keys/hyok-acme" and method == "POST":
                keys.setdefault("hyok-acme", {"type": "aes256-gcm96", "exportable": False, "latest_version": 1, "min_decryption_version": 1})
                return 204, ""
            if path == "/v1/transit/keys/hyok-acme" and method == "GET":
                if "hyok-acme" not in keys:
                    return 404, json.dumps({"errors": []})
                return 200, json.dumps({"data": keys["hyok-acme"]})
            if path == "/v1/transit/keys/hyok-acme/rotate" and method == "POST":
                keys["hyok-acme"]["latest_version"] += 1
                return 200, json.dumps({"data": keys["hyok-acme"]})
            if path == "/v1/transit/keys/hyok-acme/config" and method == "POST":
                keys["hyok-acme"]["min_decryption_version"] = int(body["min_decryption_version"])
                return 204, ""
            return 403, json.dumps({"errors": ["permission denied"]})

        vc = live_vault_ops.LiveVaultClient(vault_addr="http://vault.internal:8200", transport=fake_transport)
        created = vc.ensure_hyok_transit_key("acme")
        self.assertTrue(created["exists"])
        self.assertFalse(created["exportable"])
        self.assertFalse(created["cryptographicallyLocked"])

        withdrawn = vc.withdraw_hyok_transit_key("acme")
        self.assertEqual(withdrawn["latestVersion"], 2)
        self.assertEqual(withdrawn["minDecryptionVersion"], 2)
        self.assertTrue(withdrawn["cryptographicallyLocked"])

        restored = vc.restore_hyok_transit_key("acme")
        self.assertEqual(restored["minDecryptionVersion"], 1)
        self.assertFalse(restored["cryptographicallyLocked"])


if __name__ == "__main__":
    unittest.main()
