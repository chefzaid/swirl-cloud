#!/usr/bin/env python3
"""Tests for public_ips, loadbalancers, gpus quotas and organization-level roll-ups (TODO §54)."""

from http.server import ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import unittest
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402


def load_cloud_api():
    spec = importlib.util.spec_from_file_location("cloud_api_q", ROOT / "scripts/cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ExtendedCloudQuotaTests(unittest.TestCase):
    def test_public_ip_lb_and_gpu_quotas_plus_org_rollup_endpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(Path(tmp) / "q.sqlite3", driver=cozystack_driver.InMemoryCozystackDriver())
            api = load_cloud_api()
            tokens = {"adm-tok": {"actor": "alice", "role": "admin"}}
            server = ThreadingHTTPServer(
                ("127.0.0.1", 0),
                api.make_handler(plane, tokens, rate_limiter=api.RateLimiter(max_requests=0)),
            )
            base_url = f"http://127.0.0.1:{server.server_address[1]}"
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                plane.set_quota("acme", "p1", {"public_ips": 1, "loadbalancers": 1, "gpus": 1}, role="admin")

                # 1. Public IP limit = 1 -> first succeeds, second raises QuotaExceededError
                plane.create_resource(org_id="acme", project_id="p1", kind="public_ip", name="ip-1", size="ip-ipv4", role="admin")
                with self.assertRaises(cp.QuotaExceededError):
                    plane.create_resource(org_id="acme", project_id="p1", kind="public_ip", name="ip-2", size="ip-ipv4", role="admin")

                # 2. Load balancer limit = 1 -> first succeeds, second raises QuotaExceededError
                plane.create_resource(org_id="acme", project_id="p1", kind="loadbalancer", name="lb-1", size="lb-standard", role="admin")
                with self.assertRaises(cp.QuotaExceededError):
                    plane.create_resource(org_id="acme", project_id="p1", kind="loadbalancer", name="lb-2", size="lb-standard", role="admin")

                # 3. GPU limit = 1 -> 1 GPU VM succeeds, second GPU VM raises QuotaExceededError
                plane.create_resource(
                    org_id="acme", project_id="p1", kind="vm", name="gpu-1", size="vm-standard-2",
                    spec={"gpus": 1}, role="admin",
                )
                with self.assertRaises(cp.QuotaExceededError):
                    plane.create_resource(
                        org_id="acme", project_id="p1", kind="vm", name="gpu-2", size="vm-standard-2",
                        spec={"gpus": 1}, role="admin",
                    )

                # 4. Second project adds a VM and public IP -> org roll-up aggregates across both projects!
                plane.create_resource(org_id="acme", project_id="p2", kind="public_ip", name="ip-p2", size="ip-ipv4", role="admin")
                plane.create_resource(org_id="acme", project_id="p2", kind="vm", name="web-p2", size="vm-standard-2", role="admin")

                req = Request(f"{base_url}/v1/orgs/acme/quotas", headers={"Authorization": "Bearer adm-tok"})
                with urlopen(req, timeout=5) as resp:
                    rollup = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(rollup["totals"]["public_ips"], 2)
                self.assertEqual(rollup["totals"]["loadbalancers"], 1)
                self.assertEqual(rollup["totals"]["gpus"], 1)
                self.assertEqual(rollup["totals"]["vcpu"], 4)
                self.assertEqual(set(rollup["projects"].keys()), {"p1", "p2"})
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
                plane.close()

    def test_legacy_project_quotas_table_migrates_automatically(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "legacy.sqlite3"
            conn = sqlite3.connect(str(db))
            conn.execute("""CREATE TABLE project_quotas (
                org_id TEXT NOT NULL, project_id TEXT NOT NULL,
                vcpu INTEGER NOT NULL, memory_mib INTEGER NOT NULL,
                volume_gib INTEGER NOT NULL, bucket_gib INTEGER NOT NULL,
                resources INTEGER NOT NULL, monthly_ceiling_eur REAL NOT NULL,
                updated_at TEXT NOT NULL, PRIMARY KEY (org_id, project_id)
            )""")
            conn.execute("INSERT INTO project_quotas VALUES ('old','p1',8,16384,100,100,20,250.0,'2026-12-01T00:00:00Z')")
            conn.commit()
            conn.close()

            plane = cp.CloudControlPlane(db)
            try:
                q = plane.get_quota("old", "p1")
                self.assertEqual(q["limits"]["vcpu"], 8)
                self.assertEqual(q["limits"]["public_ips"], 5)
                self.assertEqual(q["limits"]["loadbalancers"], 5)
                self.assertEqual(q["limits"]["gpus"], 4)
            finally:
                plane.close()


if __name__ == "__main__":
    unittest.main()
