#!/usr/bin/env python3
"""Tests for Phase 3 Managed Kubernetes parity: Kamaji OIDC kubeconfig, node pools, and rolling upgrades."""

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
import cozystack_driver as cd


def _load_api():
    spec = importlib.util.spec_from_file_location("cloud_api_k8s_p3", ROOT / "scripts" / "cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestManagedKubernetesParity(unittest.TestCase):
    def test_oidc_kubeconfig_node_pools_and_skew_guarded_upgrade(self):
        api = _load_api()
        with tempfile.TemporaryDirectory() as tmp:
            with cp.CloudControlPlane(Path(tmp) / "cp.db") as plane:
                k8s, _ = plane.create_resource(
                    org_id="acme", project_id="prod", kind="kubernetes", name="app-cluster",
                    size="k8s-starter", spec={"version": "v1.36.4", "oidcIssuerUrl": "https://keycloak.example.eu/auth/realms/acme"},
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
                    def call(method, path, body=None):
                        req = Request(
                            f"http://127.0.0.1:{port}{path}", method=method,
                            data=json.dumps(body).encode() if body is not None else None,
                            headers={"Authorization": "Bearer owner", "Content-Type": "application/json"},
                        )
                        with urlopen(req, timeout=5) as r:
                            return r.status, json.loads(r.read().decode())

                    # 1. Fetch zero-secret Keycloak OIDC kubeconfig
                    st, kc = call("GET", f"/v1/projects/acme/prod/resources/{k8s['id']}/kubeconfig")
                    self.assertEqual(st, 200)
                    self.assertIn("oidc-login", kc["yaml"])
                    self.assertIn("keycloak.example.eu", kc["yaml"])

                    # 2. Add GPU worker node pool + verify CAPI MachineDeployment rendering
                    st, added = call("POST", f"/v1/projects/acme/prod/resources/{k8s['id']}/node-pools", {
                        "name": "gpu-pool", "vm_size": "vm-standard-4", "replicas": 2, "gpus": 1,
                    })
                    self.assertEqual(st, 202)
                    self.assertEqual(len(added["resource"]["spec"]["nodePools"]), 1)

                    docs = cd.render_manifests(added["resource"], plane._size_entry("kubernetes", "k8s-starter"))
                    mds = [d for d in docs if d["kind"] == "MachineDeployment"]
                    self.assertEqual(len(mds), 2)
                    self.assertTrue(any(d["metadata"]["name"].endswith("-pool-gpu-pool") for d in mds))

                    # 3. Rolling upgrade (+1 minor allowed, +2 minor rejected by skew policy)
                    with self.assertRaises(HTTPError) as ctx:
                        call("POST", f"/v1/projects/acme/prod/resources/{k8s['id']}/k8s-upgrade", {"target_version": "v1.38.0"})
                    self.assertEqual(ctx.exception.code, 400)
                    ctx.exception.close()

                    st, upg = call("POST", f"/v1/projects/acme/prod/resources/{k8s['id']}/k8s-upgrade", {"target_version": "v1.37.0"})
                    self.assertEqual(st, 202)
                    self.assertEqual(upg["resource"]["spec"]["version"], "v1.37.0")

                    # 4. Delete node pool
                    st, rm = call("DELETE", f"/v1/projects/acme/prod/resources/{k8s['id']}/node-pools/gpu-pool")
                    self.assertEqual(st, 202)
                    self.assertEqual(rm["resource"]["spec"]["nodePools"], [])

                    # 5. Tenant add-ons bundle (KubeVirt CSI StorageClass, CCM config, OIDC RBAC, default-deny NetPol)
                    st, ad = call("GET", f"/v1/projects/acme/prod/resources/{k8s['id']}/addons")
                    self.assertEqual(st, 200)
                    self.assertIn("kubevirt-csi-storageclass", ad["addons"])
                    self.assertIn("csi.kubevirt.io", ad["yaml"])
                    self.assertIn("swirl-cloud-ccm-config", ad["yaml"])
                    self.assertIn("swirl-oidc-acme-admins", ad["yaml"])
                    self.assertIn("default-deny-ingress", ad["yaml"])
                finally:
                    srv.shutdown()
                    srv.server_close()


if __name__ == "__main__":
    unittest.main()
