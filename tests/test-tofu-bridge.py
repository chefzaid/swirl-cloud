#!/usr/bin/env python3
"""End-to-end portability & drift tests for scripts/swirl-tofu-bridge.py across two /v1 endpoints."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
BRIDGE = ROOT / "scripts/swirl-tofu-bridge.py"
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_control_plane as cp  # noqa: E402
import cloud_tofu  # noqa: E402
import cozystack_driver  # noqa: E402


def _load_api_module():
    spec = importlib.util.spec_from_file_location("cloud_api_tofu_mod", ROOT / "scripts/cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _run_bridge(*args: str, api_key: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["SWIRL_CLOUD_API_KEY"] = api_key
    return subprocess.run(
        [sys.executable, str(BRIDGE), *args],
        cwd=str(ROOT),
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


class TofuBridgePortabilityTests(unittest.TestCase):
    def test_same_hcl_targets_self_hosted_and_hosted_with_zero_drift(self) -> None:
        api_mod = _load_api_module()
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            plane_self = cp.CloudControlPlane(str(t / "self.db"), driver=cozystack_driver.InMemoryCozystackDriver())
            plane_hosted = cp.CloudControlPlane(str(t / "hosted.db"), driver=cozystack_driver.InMemoryCozystackDriver())

            # Build multi-resource stack on self-hosted Swirl Cloud
            net, _ = plane_self.create_resource(
                org_id="acme", project_id="shop", kind="network", name="app-net",
                size="standard", region="eu-west-1", spec={"cidr": "10.50.0.0/24"},
                actor="alice", role="developer",
            )
            vol, _ = plane_self.create_resource(
                org_id="acme", project_id="shop", kind="volume", name="data-vol",
                size="vol-replicated-20", region="eu-west-1",
                actor="alice", role="developer",
            )
            plane_self.create_resource(
                org_id="acme", project_id="shop", kind="vm", name="api-1",
                size="vm-standard-2", region="eu-west-1",
                spec={"image": "ubuntu-24.04-lts", "networkId": net["id"], "volumeIds": [vol["id"]]},
                tags={"env": "staging", "tier": "web"},
                actor="alice", role="developer",
            )
            plane_self.create_resource(
                org_id="acme", project_id="shop", kind="postgres", name="shop-db",
                size="pg-hobby-1", region="eu-west-1",
                tags={"env": "staging"},
                actor="alice", role="developer",
            )

            hosted_key = plane_hosted.create_api_key(
                org_id="acme", project_id="shop", name="tofu-bot", role="developer",
                actor="root", actor_role="owner",
            )["token"]

            srv_hosted = api_mod.ThreadingHTTPServer(
                ("127.0.0.1", 0),
                api_mod.make_handler(plane_hosted, {}),
            )
            port = srv_hosted.server_address[1]
            hosted_endpoint = f"http://127.0.0.1:{port}/v1"
            thread = threading.Thread(target=srv_hosted.serve_forever, daemon=True)
            thread.start()

            try:
                # Export HCL from self-hosted cluster
                self_resources = plane_self.list_resources("acme", "shop", actor="alice", role="developer")
                hcl = cloud_tofu.render_opentofu("acme", "shop", self_resources, endpoint="https://self.example.eu/v1")
                tf_path = t / "main.tf"
                tf_path.write_text(hcl, encoding="utf-8")

                # 1) Plan against hosted endpoint -> 4 creates, 0 live mutations
                p1 = _run_bridge("plan", str(tf_path), "--endpoint", hosted_endpoint, api_key=hosted_key)
                self.assertEqual(p1.returncode, 0, p1.stderr)
                p1_data = json.loads(p1.stdout)
                self.assertTrue(p1_data["hasChanges"])
                self.assertEqual(p1_data["summary"]["create"], 4)
                self.assertEqual(len(plane_hosted.list_resources("acme", "shop", actor="root", role="owner")), 0)

                # 2) Apply same HCL against hosted endpoint
                a1 = _run_bridge("apply", str(tf_path), "--endpoint", hosted_endpoint, api_key=hosted_key)
                self.assertEqual(a1.returncode, 0, a1.stderr)
                a1_data = json.loads(a1.stdout)
                self.assertEqual(a1_data["created"], 4)

                # Verify symbolic references (networkId & volumeIds) resolved to hosted IDs
                hosted_res = {
                    r["name"]: r for r in plane_hosted.list_resources("acme", "shop", actor="root", role="owner")
                }
                self.assertEqual(hosted_res["api-1"]["spec"]["networkId"], hosted_res["app-net"]["id"])
                self.assertEqual(hosted_res["api-1"]["spec"]["volumeIds"], [hosted_res["data-vol"]["id"]])

                # 3) Second plan shows zero drift
                p2 = _run_bridge("plan", str(tf_path), "--endpoint", hosted_endpoint, api_key=hosted_key)
                self.assertEqual(p2.returncode, 0, p2.stderr)
                p2_data = json.loads(p2.stdout)
                self.assertFalse(p2_data["hasChanges"])
                self.assertEqual(p2_data["summary"]["noop"], 4)

                # 4) Edit VM size in HCL -> plan detects resize, apply resizes cleanly
                tf_path.write_text(hcl.replace('"vm-standard-2"', '"vm-standard-4"'), encoding="utf-8")
                p3 = _run_bridge("plan", str(tf_path), "--endpoint", hosted_endpoint, api_key=hosted_key)
                self.assertEqual(p3.returncode, 0, p3.stderr)
                self.assertEqual(json.loads(p3.stdout)["summary"]["resize"], 1)

                a3 = _run_bridge("apply", str(tf_path), "--endpoint", hosted_endpoint, api_key=hosted_key)
                self.assertEqual(a3.returncode, 0, a3.stderr)
                self.assertEqual(json.loads(a3.stdout)["resized"], 1)

                # 5) Remove postgres block & apply --prune -> cleanly deletes it
                trimmed_res = [r for r in self_resources if r["kind"] != "postgres"]
                tf_path.write_text(
                    cloud_tofu.render_opentofu("acme", "shop", trimmed_res, endpoint=hosted_endpoint).replace(
                        '"vm-standard-2"', '"vm-standard-4"'
                    ),
                    encoding="utf-8",
                )
                p4 = _run_bridge("plan", str(tf_path), "--prune", api_key=hosted_key)
                self.assertEqual(p4.returncode, 0, p4.stderr)
                self.assertEqual(json.loads(p4.stdout)["summary"]["destroy"], 1)

                a4 = _run_bridge("apply", str(tf_path), "--prune", api_key=hosted_key)
                self.assertEqual(a4.returncode, 0, a4.stderr)
                self.assertEqual(json.loads(a4.stdout)["deleted"], 1)
                self.assertEqual(len(plane_hosted.list_resources("acme", "shop", actor="root", role="owner")), 3)
            finally:
                srv_hosted.shutdown()
                srv_hosted.server_close()
                plane_self.close()
                plane_hosted.close()


if __name__ == "__main__":
    unittest.main()
