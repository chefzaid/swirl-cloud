#!/usr/bin/env python3
"""Tests for EC2/OpenStack-compatible VM Instance Metadata Service (IMDS)."""

import http.server
import importlib.util
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

import cloud_control_plane as cp
import cloud_imds


def _load_api():
    spec = importlib.util.spec_from_file_location("cloud_api_imds_test", ROOT / "scripts" / "cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestVmImds(unittest.TestCase):
    def test_imds_endpoint_and_path_lookup(self):
        api = _load_api()
        with tempfile.TemporaryDirectory() as tmp:
            with cp.CloudControlPlane(Path(tmp) / "cp.db") as plane:
                vm, _ = plane.create_resource(
                    org_id="acme", project_id="prod", kind="vm", name="api-node-01",
                    size="vm-micro-1", region="eu-west-1",
                    spec={"image": "ubuntu-24.04-lts", "sshPublicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey alice@eu"},
                    actor="alice", role="owner",
                )
                srv = http.server.ThreadingHTTPServer(
                    ("127.0.0.1", 0),
                    api.make_handler(plane, {"owner": {"actor": "alice", "role": "owner"}}, rate_limiter=api.RateLimiter(max_requests=0)),
                )
                port = srv.server_address[1]
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    req = Request(
                        f"http://127.0.0.1:{port}/v1/projects/acme/prod/resources/{vm['id']}/imds",
                        headers={"Authorization": "Bearer owner"},
                    )
                    with urlopen(req, timeout=5) as r:
                        self.assertEqual(r.status, 200)
                        doc = json.loads(r.read().decode())
                    self.assertEqual(doc["meta-data"]["instance-id"], vm["id"])
                    self.assertEqual(doc["meta-data"]["instance-type"], "vm-micro-1")
                    self.assertEqual(doc["meta-data"]["placement"]["region"], "eu-west-1")
                    self.assertFalse(doc["meta-data"]["security"]["ssh_pwauth"])
                    ct, val = cloud_imds.lookup_imds_path(doc, "placement/region")
                    self.assertEqual(ct, "text/plain")
                    self.assertEqual(val.strip(), "eu-west-1")
                finally:
                    srv.shutdown()
                    srv.server_close()


if __name__ == "__main__":
    unittest.main()
