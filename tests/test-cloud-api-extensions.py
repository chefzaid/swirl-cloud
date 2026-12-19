#!/usr/bin/env python3
"""Integration tests for extended /v1 HTTP API endpoints (regions, transparency log, fleet, drains, gateway)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib.util
import json
import pathlib
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402
import operator_transparency_log as otl  # noqa: E402


def _load_api_module():
    spec = importlib.util.spec_from_file_location("cloud_api_ext_mod", ROOT / "scripts/cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _req(url: str, method: str = "GET", *, token: str | None = None, payload: dict | None = None):
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = Request(url, data=data, method=method, headers=headers)
    try:
        with urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as err:
        with err:
            return err.code, json.loads(err.read().decode("utf-8"))


class CloudApiExtensionsTests(unittest.TestCase):
    def test_regions_transparency_fleet_drains_and_gateway_routes(self) -> None:
        api_mod = _load_api_module()
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(
                str(pathlib.Path(tmp) / "ext.db"),
                driver=cozystack_driver.InMemoryCozystackDriver(),
            )
            admin_key = plane.create_api_key(
                org_id="acme", project_id="web", name="adm", role="admin",
                actor="root", actor_role="owner",
            )["token"]
            owner_tok = "platform-owner-tok"
            viewer_tok = "platform-viewer-tok"
            srv = api_mod.ThreadingHTTPServer(
                ("127.0.0.1", 0),
                api_mod.make_handler(plane, {
                    owner_tok: {"actor": "platform-root", "role": "owner"},
                    viewer_tok: {"actor": "readonly-user", "role": "viewer"},
                }),
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                # 1) Public EU regions + OpenAPI spec
                code, regs = _req(f"{base}/v1/regions")
                self.assertEqual(code, 200)
                self.assertIn("eu-west-3", regs["regions"])

                code, spec = _req(f"{base}/v1/openapi.json")
                self.assertEqual(code, 200)
                self.assertIn("/v1/orgs/{org}/transparency-log", spec["paths"])
                self.assertIn("/v1/fleet/heartbeats", spec["paths"])

                # 2) Operator Transparency Log write (owner only) & read (org admin) + offline verify
                code, _ = _req(
                    f"{base}/v1/orgs/acme/transparency-log", method="POST", token=admin_key,
                    payload={"action": "host.patch", "target_resource": "hv-1", "reason_or_ticket": "MAINT-1"},
                )
                self.assertEqual(code, 403)

                code, rec = _req(
                    f"{base}/v1/orgs/acme/transparency-log", method="POST", token=owner_tok,
                    payload={"action": "host.patch", "target_resource": "hv-1", "reason_or_ticket": "MAINT-1"},
                )
                self.assertEqual(code, 201, rec)

                code, log_doc = _req(f"{base}/v1/orgs/acme/transparency-log", token=admin_key)
                self.assertEqual(code, 200, log_doc)
                self.assertEqual(log_doc["entry_count"], 1)
                ok, errs = otl.verify_transparency_log(log_doc)
                self.assertTrue(ok, errs)

                # 3) Zero-PII Fleet heartbeat + health rollup (viewers cannot inject heartbeats)
                now = datetime.now(timezone.utc)
                hb_payload = {
                    "installation_id": "inst-fr-01",
                    "partner_id": "msp-eu",
                    "release_version": "v1.4.0",
                    "sizing_profile": "standard",
                    "sector_profile": "health-hds",
                    "sovereignty_mode": "strict",
                    "country_code": "FR",
                    "node_count": 3,
                    "compliance_pass_ratio": 0.99,
                    "last_backup_at": cp.iso(now - timedelta(hours=1)),
                    "last_restore_drill_at": cp.iso(now - timedelta(days=10)),
                }
                code, hb_denied = _req(
                    f"{base}/v1/fleet/heartbeats", method="POST", token=viewer_tok, payload=hb_payload,
                )
                self.assertEqual(code, 403, hb_denied)
                # Project-scoped admin API keys cannot access partner fleet telemetry or manage platform hypervisors
                code, scoped_hb = _req(
                    f"{base}/v1/fleet/heartbeats", method="POST", token=admin_key, payload=hb_payload,
                )
                self.assertEqual(code, 403, scoped_hb)
                code, scoped_fh = _req(f"{base}/v1/fleet/health?partner_id=msp-eu", token=admin_key)
                self.assertEqual(code, 403, scoped_fh)
                code, scoped_host = _req(
                    f"{base}/v1/hosts", method="POST", token=admin_key,
                    payload={"name": "tenant-hv", "total_vcpu": 4, "total_memory_mib": 8192, "total_disk_gib": 100},
                )
                self.assertEqual(code, 403, scoped_host)
                code, scoped_brand = _req(
                    f"{base}/v1/partner/branding/apply", method="PUT", token=admin_key,
                    payload={"brandName": "Hijacked"},
                )
                self.assertEqual(code, 403, scoped_brand)
                code, scoped_enroll = _req(
                    f"{base}/v1/fleet/enroll", method="POST", token=admin_key,
                    payload={"installation_id": "evil-1", "partner_id": "msp-eu"},
                )
                self.assertEqual(code, 403, scoped_enroll)
                code, scoped_live_iam = _req(f"{base}/v1/live/iam/users", token=admin_key)
                self.assertEqual(code, 403, scoped_live_iam)
                code, scoped_live_restart = _req(
                    f"{base}/v1/live/workloads/apps/shop/restart", method="POST", token=admin_key,
                    payload={},
                )
                self.assertEqual(code, 403, scoped_live_restart)
                code, hb = _req(
                    f"{base}/v1/fleet/heartbeats", method="POST", token=owner_tok, payload=hb_payload,
                )
                self.assertEqual(code, 201, hb)
                code, health = _req(f"{base}/v1/fleet/health?partner_id=msp-eu", token=owner_tok)
                self.assertEqual(code, 200, health)
                self.assertEqual(health["healthy_installations"], 1)

                # 4) Project TLS telemetry drain
                code, dr = _req(
                    f"{base}/v1/projects/acme/web/drains", method="POST", token=admin_key,
                    payload={
                        "name": "soc-otlp",
                        "drain_type": "otlp-http",
                        "endpoint_url": "https://siem.acme.eu:4318/v1/logs",
                        "vault_secret_path": "tenants/acme/web/drains/soc-otlp",
                        "allowed_egress_hosts": ["siem.acme.eu"],
                        "signals": ["logs", "metrics"],
                    },
                )
                self.assertEqual(code, 201, dr)
                code, dr_list = _req(f"{base}/v1/projects/acme/web/drains", token=admin_key)
                self.assertEqual(code, 200)
                self.assertEqual(len(dr_list["items"]), 1)

                # 5) API Gateway per-consumer key creation
                code, gw = _req(
                    f"{base}/v1/projects/acme/web/gateways/orders/consumers", method="POST", token=admin_key,
                    payload={"consumer_name": "mobile-app", "rate_limit_rpm": 120, "monthly_quota": 50000},
                )
                self.assertEqual(code, 201, gw)
                self.assertTrue(gw["api_key"].startswith("swirl_gw_"))
            finally:
                srv.shutdown()
                srv.server_close()
                plane.close()


if __name__ == "__main__":
    unittest.main()
