#!/usr/bin/env python3
"""End-to-end contract audit verifying every Console UI parity modal/action against the /v1 API."""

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


def _load_api():
    spec = importlib.util.spec_from_file_location("cloud_api_parity_contracts", ROOT / "scripts" / "cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestConsoleParityContracts(unittest.TestCase):
    def test_all_console_parity_endpoints_and_ui_links(self):
        src_dir = ROOT / "scripts" / "lib" / "console" / "src"
        if src_dir.is_dir():
            console_js = "".join(p.read_text(encoding="utf-8") for p in sorted(src_dir.glob("*.js")))
        else:
            console_js = (ROOT / "scripts" / "lib" / "console" / "console.js").read_text(encoding="utf-8")
        for needle in (
            "/sync/run", "/sync/status", "/driver/capabilities",
            "/reboot", "/attach-volume", "/detach-volume", "/imds", "volumeIds",
            "/replicas", "/upgrade", "/fork", "/metrics", "pgVersion",
            "/kubeconfig", "/node-pools", "/k8s-upgrade",
            "/ai/openai", "/ai/usage", "/rag/ingest", "/rag/query", "/rag/documents",
            "/catalog/packages", "/packages", "package_slug",
            "lb-l7-https", "cidrV6", "seaweedfs", "cosi-garage", "swirlcloud_",
            "cloud-runner-broker", "configure-multi-node-sdn", "reconcile-iaas-substrate",
        ):
            self.assertIn(needle, console_js, f"Console UI missing parity link/contract: {needle}")

        api = _load_api()
        with tempfile.TemporaryDirectory() as tmp:
            with cp.CloudControlPlane(Path(tmp) / "cp.db") as plane:
                srv = http.server.ThreadingHTTPServer(
                    ("127.0.0.1", 0),
                    api.make_handler(plane, {"admin": {"actor": "alice", "role": "owner"}}, rate_limiter=api.RateLimiter(max_requests=0)),
                )
                port = srv.server_address[1]
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    def call(method, path, body=None):
                        req = Request(
                            f"http://127.0.0.1:{port}{path}",
                            method=method,
                            data=json.dumps(body).encode() if body is not None else None,
                            headers={"Authorization": "Bearer admin", "Content-Type": "application/json"},
                        )
                        with urlopen(req, timeout=10) as r:
                            return r.status, json.loads(r.read().decode())

                    st, caps = call("GET", "/v1/driver/capabilities")
                    self.assertEqual(st, 200)
                    self.assertEqual(len(caps["kinds"]), 19)

                    st, st_sync = call("GET", "/v1/sync/status")
                    self.assertEqual(st, 200)
                    self.assertIn("driver", st_sync)

                    st, ran = call("POST", "/v1/sync/run", {})
                    self.assertEqual(st, 200)
                    self.assertIn("resources", ran)
                    self.assertIn("nodes", ran)

                    # Ensure sufficient quota in test project for all 19 resource kinds
                    plane.set_quota("acme", "prod", {
                        "vcpu": 64, "memory_mib": 131072, "volume_gib": 2000, "monthly_ceiling_eur": 5000.0,
                    }, role="admin")

                    # VM + Volume lifecycle
                    _, vm_r = call("POST", "/v1/projects/acme/prod/resources", {"kind": "vm", "name": "web-01", "size": "vm-standard-2", "spec": {}})
                    vm_id = vm_r["resource"]["id"]
                    _, vol_r = call("POST", "/v1/projects/acme/prod/resources", {"kind": "volume", "name": "data-01", "size": "vol-replicated-20", "spec": {}})
                    vol_id = vol_r["resource"]["id"]
                    self.assertEqual(call("POST", f"/v1/projects/acme/prod/resources/{vm_id}/reboot", {"force": False})[0], 202)
                    st_imds, imds_doc = call("GET", f"/v1/projects/acme/prod/resources/{vm_id}/imds")
                    self.assertEqual(st_imds, 200)
                    self.assertEqual(imds_doc["meta-data"]["instance-id"], vm_id)
                    st, att = call("POST", f"/v1/projects/acme/prod/resources/{vm_id}/attach-volume", {"volume_id": vol_id})
                    self.assertEqual(st, 202)
                    self.assertIn(vol_id, att["resource"]["spec"].get("volumeIds", []))
                    st, det = call("POST", f"/v1/projects/acme/prod/resources/{vm_id}/detach-volume", {"volume_id": vol_id})
                    self.assertEqual(st, 202)
                    self.assertNotIn(vol_id, det["resource"]["spec"].get("volumeIds", []))

                    # PostgreSQL parity (create PG 17 -> replicas -> preflight upgrade 17->18 -> fork -> metrics)
                    _, pg_r = call("POST", "/v1/projects/acme/prod/resources", {"kind": "postgres", "name": "orders-db", "size": "pg-hobby-1", "spec": {"pgVersion": "17"}})
                    pg_id = pg_r["resource"]["id"]
                    self.assertEqual(call("POST", f"/v1/projects/acme/prod/resources/{pg_id}/replicas", {"count": 2, "standalone": False})[0], 202)
                    self.assertEqual(call("POST", f"/v1/projects/acme/prod/resources/{pg_id}/upgrade", {"target_version": "18", "dry_run": True})[0], 200)
                    self.assertEqual(call("POST", f"/v1/projects/acme/prod/resources/{pg_id}/fork", {"name": "orders-fork"})[0], 202)
                    st, mt = call("GET", f"/v1/projects/acme/prod/resources/{pg_id}/metrics")
                    self.assertEqual(st, 200)
                    self.assertIn("endpoints", mt)

                    # Managed Kubernetes parity
                    _, k8s_r = call("POST", "/v1/projects/acme/prod/resources", {"kind": "kubernetes", "name": "app-k8s", "size": "k8s-starter", "spec": {"version": "v1.30.2"}})
                    k8s_id = k8s_r["resource"]["id"]
                    st, kc = call("GET", f"/v1/projects/acme/prod/resources/{k8s_id}/kubeconfig")
                    self.assertEqual(st, 200)
                    self.assertTrue(kc.get("kubeconfig_yaml") or kc.get("yaml"))
                    st_ad, ad = call("GET", f"/v1/projects/acme/prod/resources/{k8s_id}/addons")
                    self.assertEqual(st_ad, 200)
                    self.assertIn("csi.kubevirt.io", ad.get("yaml", ""))
                    self.assertEqual(call("POST", f"/v1/projects/acme/prod/resources/{k8s_id}/node-pools", {"name": "gpu-pool", "vm_size": "vm-standard-2", "replicas": 2, "gpus": 1})[0], 202)
                    self.assertEqual(len(call("GET", f"/v1/projects/acme/prod/resources/{k8s_id}/node-pools")[1]["items"]), 1)
                    self.assertEqual(call("POST", f"/v1/projects/acme/prod/resources/{k8s_id}/k8s-upgrade", {"target_version": "v1.31.0"})[0], 202)
                    self.assertEqual(call("DELETE", f"/v1/projects/acme/prod/resources/{k8s_id}/node-pools/gpu-pool")[0], 202)

                    # SwirlCatalogPackage registry & installs
                    self.assertEqual(call("POST", "/v1/catalog/packages", {
                        "slug": "qdrant-vector", "displayName": "Qdrant", "version": "1.13.0",
                        "spdxLicence": "Apache-2.0", "sourceType": "helm", "sourceRef": "oci://ghcr.io/qdrant/charts/qdrant",
                        "images": ["docker.io/qdrant/qdrant:v1.13@sha256:" + "a" * 64],
                    })[0], 201)
                    self.assertEqual(len(call("GET", "/v1/catalog/packages")[1]["items"]), 1)
                    self.assertEqual(call("POST", "/v1/projects/acme/prod/packages", {"slug": "qdrant-vector"})[0], 201)
                    insts = call("GET", "/v1/projects/acme/prod/packages")[1]["items"]
                    self.assertEqual(insts[0]["package_slug"], "qdrant-vector")
                    self.assertEqual(call("DELETE", "/v1/projects/acme/prod/packages/qdrant-vector")[0], 200)

                    # Sovereign RAG & AI Gateway
                    st, r1 = call("POST", "/v1/projects/acme/prod/rag/ingest", {"title": "Runbook", "content": "Garage S3 and SeaweedFS store sovereign objects."})
                    self.assertEqual(st, 201)
                    self.assertEqual(len(call("GET", "/v1/projects/acme/prod/rag/documents")[1]["items"]), 1)
                    self.assertTrue(call("POST", "/v1/projects/acme/prod/rag/query", {"question": "What stores sovereign objects?", "top_k": 3})[1]["grounded"])
                    self.assertEqual(call("DELETE", f"/v1/projects/acme/prod/rag/documents/{r1['document']['id']}")[0], 200)
                    self.assertGreaterEqual(len(call("GET", "/v1/ai/openai/models")[1]["data"]), 4)
                    self.assertIn("total_cost_eur", call("GET", "/v1/ai/usage?org_id=acme")[1])

                    # All 7 DBaaS engines + L7 HTTPS dual-stack LB + Dual-Stack IPv6 VPC
                    for kind, sz in (
                        ("mariadb", "maria-hobby-1"),
                        ("kafka", "kafka-starter-1"),
                        ("rabbitmq", "rmq-starter-1"),
                        ("nats", "nats-starter-1"),
                        ("opensearch", "os-starter-1"),
                        ("qdrant", "qd-starter-1"),
                        ("ferretdb", "fdb-hobby-1"),
                    ):
                        self.assertEqual(call("POST", "/v1/projects/acme/prod/resources", {"kind": kind, "name": f"test-{kind}", "size": sz, "spec": {}})[0], 202)
                    self.assertEqual(call("POST", "/v1/projects/acme/prod/resources", {"kind": "loadbalancer", "name": "edge-l7", "size": "lb-l7-https", "spec": {"mode": "l7", "hostname": "app.example.eu", "stickySessions": True, "dualStack": True}})[0], 202)
                    self.assertEqual(call("POST", "/v1/projects/acme/prod/resources", {"kind": "network", "name": "vpc-dual", "size": "net-standard", "spec": {"cidr": "10.60.0.0/24", "cidrV6": "fd00:5312::/64"}})[0], 202)

                    # Offline Help Center docs include updated parity documentation
                    st, hd = call("GET", "/v1/docs")
                    self.assertEqual(st, 200)
                    self.assertGreaterEqual(len(hd.get("articles", [])), 30)
                    bodies = "\n".join(
                        (lambda d: (d.get("article") or d).get("body", ""))(call("GET", f"/v1/docs/{art}")[1])
                        for art in (
                            "using/cloud-console",
                            "using/console-iam-secrets-and-apps",
                            "using/console-finops-compliance-and-iaas",
                            "reference/commands",
                        )
                    )
                    for doc_term in ("SwirlCatalogPackage", "SeaweedFS", "Sovereign RAG Workbench", "reconcile-iaas-substrate.sh"):
                        self.assertIn(doc_term, bodies, f"Offline Help Center missing updated docs for {doc_term}")
                finally:
                    srv.shutdown()
                    srv.server_close()


if __name__ == "__main__":
    unittest.main()
