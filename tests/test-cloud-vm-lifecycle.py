#!/usr/bin/env python3
"""Tests for VM lifecycle parity: reboot, hot-attach volume, and hot-detach volume."""

import http.server
import importlib.util
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

import cloud_control_plane as cp


def _load_api():
    spec = importlib.util.spec_from_file_location("cloud_api_vm_lc", ROOT / "scripts" / "cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestVmLifecycle(unittest.TestCase):
    def test_reboot_and_hot_attach_detach_volumes(self):
        api = _load_api()
        with tempfile.TemporaryDirectory() as tmp:
            with cp.CloudControlPlane(Path(tmp) / "cp.db") as plane:
                vm, _ = plane.create_resource(
                    org_id="acme", project_id="prod", kind="vm", name="app-01", size="vm-burstable-1",
                    spec={"image": "ubuntu-24.04-lts"}, actor="alice", role="owner",
                )
                vol, _ = plane.create_resource(
                    org_id="acme", project_id="prod", kind="volume", name="data-disk", size="vol-replicated-20",
                    actor="alice", role="owner",
                )
                tokens = {"owner": {"actor": "alice", "role": "owner"}}
                srv = http.server.ThreadingHTTPServer(
                    ("127.0.0.1", 0),
                    api.make_handler(plane, tokens, rate_limiter=api.RateLimiter(max_requests=0)),
                )
                port = srv.server_address[1]
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    def call(path, body):
                        req = Request(
                            f"http://127.0.0.1:{port}{path}", method="POST",
                            data=json.dumps(body).encode(),
                            headers={"Authorization": "Bearer owner", "Content-Type": "application/json"},
                        )
                        with urlopen(req, timeout=5) as r:
                            return r.status, json.loads(r.read().decode())

                    # 1. Reboot VM
                    st, rb = call(f"/v1/projects/acme/prod/resources/{vm['id']}/reboot", {"force": False})
                    self.assertEqual(st, 202)
                    self.assertEqual(rb["resource"]["spec"]["rebootCount"], 1)

                    # 2. Hot-attach volume
                    st, att = call(f"/v1/projects/acme/prod/resources/{vm['id']}/attach-volume", {"volume_id": vol["id"]})
                    self.assertEqual(st, 202)
                    self.assertIn(vol["id"], att["resource"]["spec"]["volumeIds"])

                    # 3. Duplicate attach rejected with 400
                    with self.assertRaises(HTTPError) as ctx:
                        call(f"/v1/projects/acme/prod/resources/{vm['id']}/attach-volume", {"volume_id": vol["id"]})
                    self.assertEqual(ctx.exception.code, 400)
                    ctx.exception.close()

                    # 4. Hot-detach volume
                    st, det = call(f"/v1/projects/acme/prod/resources/{vm['id']}/detach-volume", {"volume_id": vol["id"]})
                    self.assertEqual(st, 202)
                    self.assertNotIn(vol["id"], det["resource"]["spec"]["volumeIds"])
                finally:
                    srv.shutdown()
                    srv.server_close()


if __name__ == "__main__":
    unittest.main()
