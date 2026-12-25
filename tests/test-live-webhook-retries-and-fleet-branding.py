#!/usr/bin/env python3
"""Tests for persistent webhook exponential-backoff retries, signed fleet heartbeats, and live runtime branding (TODO §67 B)."""

from __future__ import annotations

import hashlib
import hmac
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

SPEC = importlib.util.spec_from_file_location("cloud_api_c9_test", ROOT / "scripts/cloud-api.py")
cloud_api = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(cloud_api)


class LiveWebhookRetriesAndFleetBrandingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.plane = cp.CloudControlPlane(Path(self.tmp.name) / "cloud.db")
        self.webhook_status = 503

        def flaky_transport(url: str, body: bytes, headers: dict[str, str]) -> tuple[int, str]:
            return self.webhook_status, "upstream unavailable" if self.webhook_status >= 500 else '{"ok":true}'

        self.tokens = {
            "admin-tok": {"actor": "alice@example.eu", "role": "admin"},
            "dev-tok": {"actor": "bob@example.eu", "role": "developer"},
        }
        handler = cloud_api.make_handler(self.plane, self.tokens, webhook_transport=flaky_transport)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.srv.server_port
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.plane.close()
        self.tmp.cleanup()

    def req(self, method: str, path: str, body: dict | bytes | None = None, token: str | None = "admin-tok", extra_headers: dict | None = None) -> tuple[int, dict]:
        if isinstance(body, bytes):
            data = body
        elif body is not None:
            data = json.dumps(body).encode("utf-8")
        else:
            data = None
        headers = dict(extra_headers or {})
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if data is not None and "Content-Type" not in headers:
            headers["Content-Type"] = "application/json"
        r = Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=headers, method=method)
        try:
            with urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_webhook_transient_503_queues_and_recovers_on_retry(self) -> None:
        code, created = self.req(
            "POST",
            "/v1/projects/acme/web/webhooks",
            {"name": "ops-hook", "url": "https://hooks.example.eu/ops", "secret": "strong-webhook-secret-9999"},
        )
        self.assertEqual(201, code, created)
        wh_id = created["webhook"]["id"]

        # First attempt returns 503 -> automatically queued in webhook_retry_queue
        self.webhook_status = 503
        code, r1 = self.req("POST", f"/v1/projects/acme/web/webhooks/{wh_id}/test", {"live": True})
        self.assertEqual(200, code, r1)
        self.assertFalse(r1["delivery"]["ok"])
        self.assertTrue(r1["delivery"]["retry_queued_id"])

        code, q1 = self.req("GET", f"/v1/projects/acme/web/webhooks/{wh_id}/retries")
        self.assertEqual(200, code, q1)
        self.assertEqual(q1["items"][0]["status"], "pending")

        # Queue a pending retry in a DIFFERENT tenant (other/prod) and confirm acme/web process-retries never touches it
        code, other_wh = self.req(
            "POST",
            "/v1/projects/other/prod/webhooks",
            {"name": "other-hook", "url": "https://hooks.other.example.eu/ops", "secret": "strong-webhook-secret-8888"},
        )
        self.assertEqual(201, code, other_wh)
        other_id = other_wh["webhook"]["id"]
        code, r_other = self.req("POST", f"/v1/projects/other/prod/webhooks/{other_id}/test", {"live": True})
        self.assertEqual(200, code, r_other)
        self.assertTrue(r_other["delivery"]["retry_queued_id"])

        # Destination recovers -> acme/web process-retries delivers ONLY acme/web's pending row
        self.webhook_status = 200
        code, proc = self.req("POST", "/v1/projects/acme/web/webhooks/process-retries", {"force": True})
        self.assertEqual(200, code, proc)
        self.assertEqual(proc["processed"], 1)
        self.assertEqual(proc["succeeded"], 1)

        code, q2 = self.req("GET", f"/v1/projects/acme/web/webhooks/{wh_id}/retries")
        self.assertEqual(q2["items"][0]["status"], "delivered")
        # other/prod's pending retry remains untouched
        code, q_other = self.req("GET", f"/v1/projects/other/prod/webhooks/{other_id}/retries")
        self.assertEqual(q_other["items"][0]["status"], "pending")

    def test_webhook_delivery_refuses_http_redirects_to_prevent_ssrf(self) -> None:
        from http.server import BaseHTTPRequestHandler
        import live_webhook_worker

        hits: list[str] = []

        class _RedirectHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_POST(self):
                hits.append(self.path)
                if self.path == "/hook":
                    self.send_response(307)
                    self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/internal-secret")
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"leaked")

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            res = live_webhook_worker.deliver_webhook_now(
                self.plane,
                webhook_id="wh-redir",
                org_id="acme",
                project_id="web",
                event="deploy.completed",
                url=f"http://127.0.0.1:{srv.server_port}/hook",
                signing_secret="secret-key-1234",
                payload={"ok": True},
                actor="alice",
                skip_ssrf_for_test=True,
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["http_status"], 307)
            self.assertEqual(hits, ["/hook"], f"Redirect target must NEVER be followed: {hits}")
        finally:
            srv.shutdown()
            srv.server_close()

        # CRLF in event header rejected and SSRF-blocked retry row is dead-lettered without stalling queue
        import deployment_webhooks  # noqa: PLC0415
        with self.assertRaises(deployment_webhooks.WebhookError):
            live_webhook_worker.deliver_webhook_now(
                self.plane,
                webhook_id="wh-crlf",
                org_id="acme",
                project_id="web",
                event="deploy\r\nX-Evil: 1",
                url="https://hooks.example.eu/x",
                signing_secret="secret-key-1234",
                payload={},
                actor="alice",
                skip_ssrf_for_test=True,
            )
        self.plane.conn.execute(
            """INSERT INTO webhook_retry_queue
               (id, webhook_id, org_id, project_id, event, url, signing_secret, payload_json, actor, attempts, max_attempts, next_attempt_at, last_error, status, created_at)
               VALUES ('rtry-ssrf', 'wh-ssrf', 'acme', 'web', 'deployment.failed', 'https://169.254.169.254/latest', 'secret-key-1234', '{}', 'alice', 1, 5, '2020-01-01T00:00:00Z', 'err', 'pending', '2020-01-01T00:00:00Z')"""
        )
        self.plane.conn.commit()
        proc_ssrf = live_webhook_worker.process_due_retries(self.plane, org_id="acme", project_id="web", force_all=True)
        self.assertEqual(proc_ssrf["dead_lettered"], 1)

    def test_signed_zero_pii_fleet_heartbeat_and_runtime_branding(self) -> None:
        # Enroll customer cluster
        code, enr = self.req("POST", "/v1/fleet/enroll", {"installation_id": "eu-cust-01", "partner_id": "nordic-msp"})
        self.assertEqual(201, code, enr)
        secret = enr["hmac_secret"]
        self.assertTrue(secret.startswith("swirl_flt_"))

        hb = {
            "installation_id": "eu-cust-01",
            "partner_id": "nordic-msp",
            "release_version": "v1.4.0",
            "sizing_profile": "standard",
            "sector_profile": "general",
            "sovereignty_mode": "strict",
            "country_code": "FR",
            "node_count": 3,
            "compliance_pass_ratio": 0.96,
            "active_alerts": 0,
            "eol_warnings": 0,
            "last_backup_at": "2026-12-14T05:00:00Z",
            "last_restore_drill_at": "2026-12-10T05:00:00Z",
        }
        raw = json.dumps(hb, sort_keys=True).encode("utf-8")
        good_sig = "sha256=" + hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()

        # Oversized unauthenticated heartbeat payload (>64 KiB) -> 413 Payload Too Large
        code, big_hb = self.req(
            "POST", "/v1/fleet/heartbeat", b"x" * (65 * 1024), token=None,
            extra_headers={"X-Swirl-Installation-Id": "eu-cust-01", "X-Swirl-Signature-256": "sha256=deadbeef"},
        )
        self.assertEqual(413, code, big_hb)

        # Bad signature -> 401
        code, bad_sig = self.req(
            "POST", "/v1/fleet/heartbeat", raw, token=None,
            extra_headers={"X-Swirl-Installation-Id": "eu-cust-01", "X-Swirl-Signature-256": "sha256=deadbeef"},
        )
        self.assertEqual(401, code, bad_sig)

        # Valid signed heartbeat -> 200 & shows up in /v1/fleet/health
        code, ok_hb = self.req(
            "POST", "/v1/fleet/heartbeat", raw, token=None,
            extra_headers={"X-Swirl-Installation-Id": "eu-cust-01", "X-Swirl-Signature-256": good_sig},
        )
        self.assertEqual(200, code, ok_hb)
        self.assertTrue(ok_hb["accepted"])

        code, health = self.req("GET", "/v1/fleet/health?partner_id=nordic-msp")
        self.assertEqual(200, code, health)
        self.assertEqual(health["total_installations"], 1)
        self.assertEqual(health["total_nodes"], 3)

        # Runtime partner white-label branding apply -> read -> reset
        code, applied = self.req(
            "PUT",
            "/v1/partner/branding/apply",
            {
                "brandName": "Nordic Sovereign Cloud",
                "slug": "nordic-cloud",
                "domain": "cloud.nordic.example",
                "supportEmail": "noc@nordic.example",
                "primaryColor": "#1B4332",
                "accentColor": "#6A33A6",
                "marginPct": 25,
                "languages": ["en"],
            },
        )
        self.assertEqual(200, code, applied)
        self.assertTrue(applied["active"])

        code, cur = self.req("GET", "/v1/branding", token=None)
        self.assertEqual(200, code, cur)
        self.assertEqual(cur["brandName"], "Nordic Sovereign Cloud")

        code, rst = self.req("DELETE", "/v1/partner/branding/apply", {})
        self.assertEqual(200, code, rst)
        self.assertFalse(rst["active"])

        # Keycloak theme CSS sanitizer & live ConfigMap patcher
        import live_k8s_ops, partner_branding  # noqa: PLC0415
        css = partner_branding.render_keycloak_override_css(
            primary_color="#1B4332", accent_color="#6A33A6", brand_name="Nordic Sovereign Cloud",
        )
        self.assertIn("--swirl-primary: #1B4332;", css)
        self.assertIn("--swirl-highlight: #6A33A6;", css)

        patched = []
        k8s = live_k8s_ops.LiveK8sClient(api_base="https://127.0.0.1:6443", token="tok")
        k8s._request = lambda m, p, b=None, **kw: (patched.append((m, p, b)), {"metadata": {"resourceVersion": "99"}})[1]
        sync_res = k8s.update_keycloak_partner_theme_css(css)
        self.assertTrue(sync_res["synced"])
        self.assertEqual(patched[0][0], "PATCH")
        self.assertEqual(patched[0][1], "/api/v1/namespaces/infra/configmaps/keycloak-partner-theme")
        with self.assertRaises(live_k8s_ops.LiveK8sError):
            k8s.update_keycloak_partner_theme_css("@import url(https://evil.example/a.css);")


if __name__ == "__main__":
    unittest.main()
