#!/usr/bin/env python3
"""Tests for live Kubernetes/Cozystack status & cluster node capacity reconciler."""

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


def _load_api_module():
    spec = importlib.util.spec_from_file_location("cloud_api_sync_test", ROOT / "scripts" / "cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeLiveDriver(cd.InMemoryCozystackDriver):
    """In-memory driver extended with custom live inspection payloads and cluster nodes."""

    def __init__(self, inspected_by_name=None, nodes=None):
        super().__init__()
        self.inspected_by_name = inspected_by_name or {}
        self.nodes = nodes or []

    def inspect_resource(self, resource):
        if resource["name"] in self.inspected_by_name:
            val = self.inspected_by_name[resource["name"]]
            if isinstance(val, Exception):
                raise val
            return val
        return super().inspect_resource(resource)

    def list_cluster_nodes(self):
        return list(self.nodes)


class TestCloudStatusSync(unittest.TestCase):
    def test_quantity_parsers(self):
        self.assertEqual(css.parse_k8s_cpu("16"), 16.0)
        self.assertEqual(css.parse_k8s_cpu("15500m"), 15.5)
        self.assertEqual(css.parse_k8s_cpu("invalid"), 0.0)
        self.assertEqual(css.parse_k8s_mib("131072Mi"), 131072)
        self.assertEqual(css.parse_k8s_mib("128Gi"), 131072)
        self.assertEqual(css.parse_k8s_mib("1048576Ki"), 1024)
        self.assertEqual(css.parse_k8s_mib("bogus"), 0)

    def test_extract_live_status_all_twelve_kinds(self):
        vm = css.extract_live_status(
            "vm",
            {"status": {"printableStatus": "Running", "ready": True, "conditions": [{"type": "Ready", "status": "True"}]}},
            secondary={"status": {"nodeName": "swirl-node-01", "interfaces": [{"ipAddresses": ["10.42.0.9", "2001:db8::9", "fe80::1"]}]}},
        )
        self.assertEqual(vm["actual_state"], "running")
        self.assertEqual(vm["endpoints"]["privateIpv4"], "10.42.0.9")
        self.assertEqual(vm["endpoints"]["publicIpv6"], "2001:db8::9")
        self.assertEqual(vm["endpoints"]["nodeName"], "swirl-node-01")

        vm_err = css.extract_live_status("vm", {"status": {"printableStatus": "ImagePullBackOff", "ready": False}})
        self.assertEqual(vm_err["actual_state"], "error")

        runner = css.extract_live_status("runner", {"status": {"phase": "Running", "nodeName": "swirl-node-01"}})
        self.assertEqual(runner["actual_state"], "running")

        vol = css.extract_live_status("volume", {"status": {"phase": "Bound", "capacity": {"storage": "40Gi"}}})
        self.assertEqual(vol["actual_state"], "running")
        self.assertEqual(vol["endpoints"]["capacity"], "40Gi")

        pg = css.extract_live_status("postgres", {
            "metadata": {"name": "pg-main", "namespace": "tenant-acme-prod"},
            "status": {"phase": "Cluster in healthy state", "readyInstances": 2, "instances": 2, "currentPrimary": "pg-main-1"},
        })
        self.assertEqual(pg["actual_state"], "running")
        self.assertEqual(pg["endpoints"]["rwHost"], "pg-main-rw.tenant-acme-prod.svc")
        self.assertEqual(pg["endpoints"]["currentPrimary"], "pg-main-1")

        vk = css.extract_live_status("valkey", {
            "metadata": {"name": "cache", "namespace": "tenant-acme-prod"},
            "spec": {"replicas": 1},
            "status": {"readyReplicas": 1},
        })
        self.assertEqual(vk["actual_state"], "running")
        self.assertEqual(vk["endpoints"]["port"], 6379)

        lb = css.extract_live_status("loadbalancer", {
            "metadata": {"name": "web-lb", "namespace": "tenant-acme-prod"},
            "spec": {"type": "LoadBalancer", "clusterIP": "10.43.1.2"},
            "status": {"loadBalancer": {"ingress": [{"ip": "203.0.113.10"}]}},
        })
        self.assertEqual(lb["actual_state"], "running")
        self.assertEqual(lb["endpoints"]["externalIps"], ["203.0.113.10"])

        k8s = css.extract_live_status("kubernetes", {
            "status": {
                "controlPlaneEndpoint": "10.43.5.10:6443",
                "kubernetes": {"version": {"status": "Ready"}},
                "kubeconfig": {"admin": {"secretName": "k8s-admin-kubeconfig"}},
            },
        })
        self.assertEqual(k8s["actual_state"], "running")
        self.assertEqual(k8s["endpoints"]["controlPlaneEndpoint"], "10.43.5.10:6443")

        bkt = css.extract_live_status("bucket", {"status": {"bucketReady": True, "bucketName": "bkt-media-1"}})
        self.assertEqual(bkt["actual_state"], "running")
        self.assertEqual(bkt["endpoints"]["bucketName"], "bkt-media-1")

        pip = css.extract_live_status("public_ip", {"status": {"ready": True, "v4Ip": "198.51.100.7", "v6Ip": "2001:db8::7"}})
        self.assertEqual(pip["actual_state"], "running")
        self.assertEqual(pip["endpoints"]["ipv4"], "198.51.100.7")

        net = css.extract_live_status("network", {"spec": {"cidrBlock": "10.50.0.0/24"}, "status": {"conditions": [{"type": "Ready", "status": "True"}]}})
        self.assertEqual(net["actual_state"], "running")

        ch = css.extract_live_status("clickhouse", {"status": {"status": "Completed", "endpoint": "ch.tenant-acme-prod.svc:8123"}})
        self.assertEqual(ch["actual_state"], "running")
        self.assertEqual(ch["endpoints"]["endpoint"], "ch.tenant-acme-prod.svc:8123")

        fw = css.extract_live_status("firewall", {"metadata": {"name": "web-fw", "namespace": "tenant-acme-prod"}})
        self.assertEqual(fw["actual_state"], "running")
        self.assertEqual(fw["endpoints"]["networkPolicy"], "tenant-acme-prod/web-fw")

    def test_sync_resources_and_nodes_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            driver = _FakeLiveDriver(
                inspected_by_name={
                    "pg-live": {
                        "primary": {
                            "metadata": {"name": "pg-live", "namespace": "tenant-acme-prod"},
                            "status": {"phase": "Cluster in healthy state", "readyInstances": 1, "instances": 1, "currentPrimary": "pg-live-1"},
                        },
                        "secondary": None,
                    },
                    "vol-broken": RuntimeError("apiserver timeout"),
                },
                nodes=[
                    {
                        "metadata": {
                            "name": "swirl-node-01",
                            "labels": {
                                "kubernetes.io/arch": "amd64",
                                "topology.kubernetes.io/region": "eu-west-1",
                                "topology.kubernetes.io/zone": "a",
                            },
                        },
                        "status": {
                            "allocatable": {"cpu": "16", "memory": "125Gi", "ephemeral-storage": "850Gi"},
                            "conditions": [{"type": "Ready", "status": "True"}],
                        },
                    }
                ],
            )
            with cp.CloudControlPlane(Path(tmp) / "cp.db", driver=driver) as plane:
                pg_res, _ = plane.create_resource(
                    org_id="acme", project_id="prod", kind="postgres", name="pg-live", size="pg-hobby-1",
                    actor="alice", role="owner",
                )
                vol_res, _ = plane.create_resource(
                    org_id="acme", project_id="prod", kind="volume", name="vol-broken", size="vol-replicated-20",
                    actor="alice", role="owner",
                )
                # Run initial jobs so both resources finish creation before live sync.
                while True:
                    job = plane.claim_next_job("sync-test-worker")
                    if job is None:
                        break
                    plane.run_job_step(job, "sync-test-worker")
                # Force actual_state to provisioning to prove live sync transitions it to running.
                plane.conn.execute("UPDATE resources SET actual_state='provisioning' WHERE id=?", (pg_res["id"],))

                res_summary = css.sync_resources_once(plane)
                self.assertTrue(res_summary["supported"])
                self.assertEqual(res_summary["synced"], 1)
                self.assertEqual(res_summary["updated"], 1)
                self.assertEqual(res_summary["errors"], 1)

                refreshed = plane.get_resource(pg_res["id"], actor="alice", role="owner")
                self.assertEqual(refreshed["actual_state"], "running")
                self.assertEqual(refreshed["endpoints"]["rwHost"], "pg-live-rw.tenant-acme-prod.svc")
                self.assertIsNotNone(refreshed["last_synced_at"])

                # Active job skip check: queue a job on pg and ensure sync skips it.
                plane.conn.execute(
                    """INSERT INTO durable_jobs
                       (id, resource_id, operation, step_index, steps_json, status,
                        lease_owner, lease_expires_at, attempts, max_attempts, next_run_at,
                        last_error, created_at, updated_at)
                       VALUES ('job_active', ?, 'resize', 0, '["apply_driver"]', 'running',
                               'worker-1', '2026-12-31T00:00:00Z', 1, 3, '2026-01-01T00:00:00Z',
                               NULL, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')""",
                    (pg_res["id"],),
                )
                skip_summary = css.sync_resources_once(plane)
                self.assertEqual(skip_summary["synced"], 0)
                self.assertEqual(vol_res["kind"], "volume")

                # Node capacity sync: enroll + preserve explicit maintenance state.
                node_s1 = css.sync_nodes_once(plane)
                self.assertEqual(node_s1["enrolled"], 1)
                hosts = plane.list_hosts(actor="alice", role="owner")
                self.assertEqual(len(hosts), 1)
                self.assertEqual(hosts[0]["name"], "swirl-node-01")
                self.assertEqual(hosts[0]["total_vcpu"], 16.0)
                self.assertEqual(hosts[0]["status"], "ready")

                plane.drain_host(hosts[0]["id"], actor="alice", role="owner")
                node_s2 = css.sync_nodes_once(plane)
                self.assertEqual(node_s2["updated"], 1)
                hosts_after = plane.list_hosts(actor="alice", role="owner")
                self.assertEqual(hosts_after[0]["status"], "maintenance")

    def test_sync_http_endpoints_and_rbac(self):
        api = _load_api_module()
        with tempfile.TemporaryDirectory() as tmp:
            driver = _FakeLiveDriver(nodes=[{
                "metadata": {"name": "swirl-node-01", "labels": {"kubernetes.io/arch": "amd64"}},
                "status": {"allocatable": {"cpu": "8", "memory": "32Gi", "ephemeral-storage": "200Gi"},
                           "conditions": [{"type": "Ready", "status": "True"}]},
            }])
            with cp.CloudControlPlane(Path(tmp) / "cp.db", driver=driver) as plane:
                tokens = {
                    "owner-tok": {"actor": "owner@example", "role": "owner"},
                    "viewer-tok": {"actor": "viewer@example", "role": "viewer"},
                }
                handler_cls = api.make_handler(plane, tokens, rate_limiter=api.RateLimiter(max_requests=0))
                srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
                port = srv.server_address[1]
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    req = Request(f"http://127.0.0.1:{port}/v1/sync/run", method="POST",
                                  headers={"Authorization": "Bearer owner-tok", "Content-Type": "application/json"}, data=b"{}")
                    with urlopen(req, timeout=5) as resp:
                        body = json.loads(resp.read().decode())
                    self.assertEqual(body["nodes"]["enrolled"], 1)

                    req_get = Request(f"http://127.0.0.1:{port}/v1/sync/status",
                                      headers={"Authorization": "Bearer owner-tok"})
                    with urlopen(req_get, timeout=5) as resp:
                        st = json.loads(resp.read().decode())
                    self.assertEqual(st["nodes"]["enrolled"], 1)

                    # Viewer cannot trigger cluster-wide sync
                    req_v = Request(f"http://127.0.0.1:{port}/v1/sync/run", method="POST",
                                    headers={"Authorization": "Bearer viewer-tok", "Content-Type": "application/json"}, data=b"{}")
                    with self.assertRaises(HTTPError) as ctx:
                        urlopen(req_v, timeout=5)
                    self.assertEqual(ctx.exception.code, 403)
                    ctx.exception.close()
                finally:
                    srv.shutdown()
                    srv.server_close()


if __name__ == "__main__":
    unittest.main()
