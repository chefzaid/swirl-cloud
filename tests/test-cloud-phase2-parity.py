#!/usr/bin/env python3
"""Tests for Phase 2 parity: Cozystack DBaaS engines, L4/L7 LB, dual-stack IPv6, and SwirlCatalogPackage."""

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
import cloud_status_sync as css
import cozystack_driver as cd


def _load_api():
    spec = importlib.util.spec_from_file_location("cloud_api_p2", ROOT / "scripts" / "cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestPhase2Parity(unittest.TestCase):
    def test_all_five_cozystack_dbaas_engines_and_status_sync(self):
        with tempfile.TemporaryDirectory() as tmp:
            with cp.CloudControlPlane(Path(tmp) / "cp.db") as plane:
                cases = [
                    ("mariadb", "maria-hobby-1", 3306),
                    ("kafka", "kafka-starter-1", 9092),
                    ("rabbitmq", "rmq-starter-1", 5672),
                    ("nats", "nats-starter-1", 4222),
                    ("opensearch", "os-starter-1", 9200),
                    ("qdrant", "qd-starter-1", 6333),
                ]
                for kind, size, expected_port in cases:
                    res, _ = plane.create_resource(
                        org_id="acme", project_id="data", kind=kind, name=f"svc-{kind}",
                        size=size, actor="alice", role="owner",
                    )
                    size_entry = plane._size_entry(kind, size)
                    docs = cd.render_manifests(res, size_entry)
                    self.assertEqual([d["kind"] for d in docs], ["StatefulSet", "Service"])
                    sts = docs[0]
                    self.assertFalse(sts["spec"]["template"]["spec"]["hostUsers"])
                    self.assertEqual(docs[1]["spec"]["ports"][0]["port"], expected_port)
                    st = css.extract_live_status(kind, {
                        "metadata": {"name": f"svc-{kind}", "namespace": "tenant-acme-data"},
                        "spec": {"replicas": 1},
                        "status": {"readyReplicas": 1},
                    })
                    self.assertEqual(st["actual_state"], "running")
                    self.assertEqual(st["endpoints"]["port"], expected_port)

                # FerretDB (Apache-2.0 MongoDB-compatible proxy over CloudNativePG)
                fdb, _ = plane.create_resource(
                    org_id="acme", project_id="data", kind="ferretdb", name="svc-ferretdb",
                    size="fdb-hobby-1", actor="alice", role="owner",
                )
                fdb_docs = cd.render_manifests(fdb, plane._size_entry("ferretdb", "fdb-hobby-1"))
                self.assertEqual([d["kind"] for d in fdb_docs], ["Cluster", "StatefulSet", "Service"])
                self.assertFalse(fdb_docs[1]["spec"]["template"]["spec"]["hostUsers"])
                self.assertEqual(fdb_docs[2]["spec"]["ports"][0]["port"], 27017)
                fdb_st = css.extract_live_status("ferretdb", {
                    "metadata": {"name": "svc-ferretdb", "namespace": "tenant-acme-data"},
                    "spec": {"replicas": 1},
                    "status": {"readyReplicas": 1},
                })
                self.assertEqual(fdb_st["actual_state"], "running")
                self.assertEqual(fdb_st["endpoints"]["port"], 27017)

    def test_l7_loadbalancer_and_dual_stack_ipv6_network(self):
        lb_docs = cd.render_manifests(
            {
                "id": "lb_web", "org_id": "acme", "project_id": "prod", "kind": "loadbalancer",
                "name": "web-edge", "size": "lb-l7-https", "region": "eu-west-1",
                "desired_state": "running", "tags": {},
                "spec": {
                    "mode": "l7", "hostname": "shop.example.eu", "stickySessions": True,
                    "dualStack": True, "ports": [{"name": "http", "protocol": "TCP", "port": 8080, "targetPort": 8080}],
                },
            },
            {"family": "l7", "maxTargets": 50, "transferTiB": 10},
        )
        self.assertEqual([d["kind"] for d in lb_docs], ["Service", "Ingress"])
        self.assertEqual(lb_docs[0]["spec"]["ipFamilyPolicy"], "PreferDualStack")
        self.assertEqual(lb_docs[1]["spec"]["rules"][0]["host"], "shop.example.eu")
        self.assertEqual(lb_docs[1]["metadata"]["annotations"]["cert-manager.io/cluster-issuer"], "letsencrypt-prod")

        net_docs = cd.render_manifests(
            {
                "id": "net_dual", "org_id": "acme", "project_id": "prod", "kind": "network",
                "name": "dual-vpc", "size": "standard", "region": "eu-west-1",
                "desired_state": "running", "tags": {},
                "spec": {"cidr": "10.60.0.0/24", "cidrV6": "2001:db8:60::/64"},
            },
            {"name": "standard"},
        )
        self.assertEqual(net_docs[0]["spec"]["protocol"], "Dual")
        self.assertEqual(net_docs[0]["spec"]["cidrBlock"], "10.60.0.0/24,2001:db8:60::/64")

    def test_swirl_catalog_package_extensibility_http(self):
        api = _load_api()
        with tempfile.TemporaryDirectory() as tmp:
            with cp.CloudControlPlane(Path(tmp) / "cp.db") as plane:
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

                    # Unpinned image rejected with 400
                    with self.assertRaises(HTTPError) as ctx:
                        call("POST", "/v1/catalog/packages", {
                            "slug": "bad-pkg", "version": "1.0.0", "spdxLicence": "Apache-2.0",
                            "sourceRef": "oci://registry.example/bad:1.0.0", "images": ["docker.io/library/nginx:latest"],
                        })
                    self.assertEqual(ctx.exception.code, 400)
                    ctx.exception.close()

                    # Valid digest-pinned package registers + installs + lists + uninstalls
                    st, reg = call("POST", "/v1/catalog/packages", {
                        "slug": "qdrant-vector", "displayName": "Qdrant Vector Engine",
                        "category": "ai", "version": "1.13.4", "spdxLicence": "Apache-2.0",
                        "sourceType": "oci", "sourceRef": "oci://registry.example/qdrant:1.13.4",
                        "images": ["docker.io/qdrant/qdrant:v1.13.4@sha256:" + "a" * 64],
                        "defaultValues": {"replicas": 1},
                    })
                    self.assertEqual(st, 201)
                    self.assertEqual(reg["package"]["slug"], "qdrant-vector")

                    st, inst = call("POST", "/v1/projects/acme/ai/packages", {
                        "slug": "qdrant-vector", "release_name": "rag-store", "values": {"replicas": 3},
                    })
                    self.assertEqual(st, 201)
                    self.assertEqual(inst["install"]["values"]["replicas"], 3)

                    _, listed = call("GET", "/v1/projects/acme/ai/packages")
                    self.assertEqual(len(listed["items"]), 1)

                    st, un = call("DELETE", "/v1/projects/acme/ai/packages/rag-store")
                    self.assertEqual(st, 200)
                    self.assertEqual(un["status"], "uninstalled")
                finally:
                    srv.shutdown()
                    srv.server_close()


if __name__ == "__main__":
    unittest.main()
