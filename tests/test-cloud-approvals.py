#!/usr/bin/env python3
"""Tests for org-wide monthly ceilings and two-person order approvals (TODO §57)."""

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
import cozystack_driver  # noqa: E402


def load_cloud_api():
    spec = importlib.util.spec_from_file_location("cloud_api_appr", ROOT / "scripts/cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def http_json(base_url, method, path, token, payload=None):
    headers = {"Authorization": f"Bearer {token}"}
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = Request(f"{base_url}{path}", data=data, method=method, headers=headers)
    try:
        with urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as err:
        with err:
            return err.code, json.loads(err.read().decode("utf-8"))


class CloudOrderSafeguardTests(unittest.TestCase):
    def test_org_ceiling_and_two_person_approval_over_http_api(self):
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(Path(tmp) / "appr.sqlite3", driver=cozystack_driver.InMemoryCozystackDriver())
            api = load_cloud_api()
            tokens = {
                "alice-tok": {"actor": "alice", "role": "owner"},
                "bob-tok": {"actor": "bob", "role": "owner"},
            }
            server = ThreadingHTTPServer(
                ("127.0.0.1", 0),
                api.make_handler(plane, tokens, rate_limiter=api.RateLimiter(max_requests=0)),
            )
            base_url = f"http://127.0.0.1:{server.server_address[1]}"
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                # Set org ceiling = 180 EUR/mo, dual-approval threshold = 100 EUR/mo.
                st, pol = http_json(
                    base_url, "PUT", "/v1/orgs/acme/policy", "alice-tok",
                    {"monthly_ceiling_eur": 180.0, "dual_approval_threshold_eur": 100.0},
                )
                self.assertEqual(st, 200, pol)
                self.assertEqual(pol["monthly_ceiling_eur"], 180.0)
                self.assertEqual(pol["dual_approval_threshold_eur"], 100.0)

                # Small order (vm-standard-2 = 38 EUR <= 100 EUR) succeeds directly in project-1.
                st1, r1 = http_json(
                    base_url, "POST", "/v1/projects/acme/p1/resources", "alice-tok",
                    {"kind": "vm", "name": "small-1", "size": "vm-standard-2"},
                )
                self.assertEqual(st1, 202, r1)

                # Large order (vm-standard-8 = 145 EUR) in project-2 exceeds 180 EUR org ceiling (38+145=183 > 180).
                st_ceil, err_ceil = http_json(
                    base_url, "POST", "/v1/projects/acme/p2/resources", "alice-tok",
                    {"kind": "vm", "name": "big-1", "size": "vm-standard-8"},
                )
                self.assertEqual(st_ceil, 409, err_ceil)
                self.assertIn("Organization monthly spending ceiling exceeded", err_ceil["error"])

                # Raise org ceiling to 300 EUR; now 145 EUR order fits ceiling but trips 100 EUR dual-approval threshold!
                http_json(
                    base_url, "PUT", "/v1/orgs/acme/policy", "bob-tok",
                    {"monthly_ceiling_eur": 300.0, "dual_approval_threshold_eur": 100.0},
                )
                st_direct, body_direct = http_json(
                    base_url, "POST", "/v1/projects/acme/p2/resources", "alice-tok",
                    {"kind": "vm", "name": "big-1", "size": "vm-standard-8"},
                )
                self.assertEqual(st_direct, 409, body_direct)
                self.assertIn("dual-approval", body_direct["error"])

                # Submit approval request as alice.
                st_req, req_body = http_json(
                    base_url, "POST", "/v1/projects/acme/p2/approvals", "alice-tok",
                    {"kind": "vm", "name": "big-1", "size": "vm-standard-8"},
                )
                self.assertEqual(st_req, 201, req_body)
                appr_id = req_body["approval"]["id"]

                # Self-approval by alice is strictly refused (HTTP 403)!
                st_self, err_self = http_json(
                    base_url, "POST", f"/v1/projects/acme/p2/approvals/{appr_id}/approve", "alice-tok", {}
                )
                self.assertEqual(st_self, 403, err_self)
                self.assertIn("self-approval", err_self["error"])

                # Second person bob approves -> provisioned!
                st_ok, approved = http_json(
                    base_url, "POST", f"/v1/projects/acme/p2/approvals/{appr_id}/approve", "bob-tok", {}
                )
                self.assertEqual(st_ok, 202, approved)
                self.assertEqual(approved["approval"]["status"], "executed")
                self.assertEqual(approved["approval"]["approved_by"], "bob")
                self.assertEqual(approved["resource"]["size"], "vm-standard-8")

                # Verify audit events recorded policy changes & approval.
                org_events = plane.list_audit_events("acme", "platform", limit=20)
                self.assertTrue(any(e["action"] == "org_policy.set" for e in org_events))
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
                plane.close()


if __name__ == "__main__":
    unittest.main()
