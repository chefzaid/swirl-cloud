#!/usr/bin/env python3
"""Tests for Ubicloud PostgreSQL parity: read replicas, major upgrades, instant forks, and metrics."""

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
    spec = importlib.util.spec_from_file_location("cloud_api_pg_parity", ROOT / "scripts" / "cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestPostgresParity(unittest.TestCase):
    def test_manifest_rendering_for_replicas_fork_and_cnpg_v1_schema(self):
        pg_size = {"instances": 1, "ha": False, "storageGiB": 20, "maxConnections": 100, "vcpu": 1, "memoryMiB": 2048, "pitr": True}
        res = {
            "id": "res_pg_01", "org_id": "acme", "project_id": "prod", "kind": "postgres",
            "name": "primary-db", "size": "pg-hobby-1", "region": "eu-west-1",
            "desired_state": "running", "tags": {},
            "spec": {
                "readReplicas": 2,
                "pgVersion": "18",
                "backupDestinationPath": "s3://pg-wal/acme/primary-db",
                "backupEndpointURL": "http://garage.infra.svc.cluster.local:3900",
            },
        }
        docs = cd.render_manifests(res, pg_size)
        cluster = docs[0]
        self.assertEqual(cluster["kind"], "Cluster")
        self.assertEqual(cluster["spec"]["instances"], 3)
        self.assertNotIn("securityContext", cluster["spec"])
        self.assertEqual(cluster["spec"]["postgresUID"], 26)
        self.assertEqual(cluster["spec"]["backup"]["barmanObjectStore"]["endpointURL"], "http://garage.infra.svc.cluster.local:3900")
        poolers = [d for d in docs if d["kind"] == "Pooler"]
        self.assertEqual(len(poolers), 1)
        self.assertEqual(poolers[0]["spec"]["type"], "ro")

        # Fork from CSI VolumeSnapshot
        fork_res = {**res, "id": "res_pg_02", "name": "fork-db", "spec": {"forkFromSnapshot": "res-pg-01-snap-latest"}}
        fork_docs = cd.render_manifests(fork_res, pg_size)
        vs = fork_docs[0]["spec"]["bootstrap"]["recovery"]["volumeSnapshots"]["storage"]
        self.assertEqual(vs["name"], "res-pg-01-snap-latest")
        self.assertEqual(vs["kind"], "VolumeSnapshot")

    def test_replicas_upgrade_fork_and_metrics_via_http(self):
        api = _load_api()
        with tempfile.TemporaryDirectory() as tmp:
            with cp.CloudControlPlane(Path(tmp) / "cp.db") as plane:
                pg, _ = plane.create_resource(
                    org_id="acme", project_id="prod", kind="postgres", name="orders-db",
                    size="pg-hobby-1", spec={"pgVersion": "17"}, actor="alice", role="owner",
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
                        data = json.dumps(body).encode() if body is not None else None
                        req = Request(
                            f"http://127.0.0.1:{port}{path}", data=data, method=method,
                            headers={"Authorization": "Bearer owner", "Content-Type": "application/json"},
                        )
                        with urlopen(req, timeout=5) as r:
                            return r.status, json.loads(r.read().decode())

                    # 1. Scale read replicas
                    st, r1 = call("POST", f"/v1/projects/acme/prod/postgres/{pg['id']}/replicas", {"count": 2})
                    self.assertEqual(st, 202)
                    self.assertEqual(r1["resource"]["spec"]["readReplicas"], 2)

                    # 2. Standalone streaming replica
                    st, r2 = call("POST", f"/v1/projects/acme/prod/postgres/{pg['id']}/replicas", {"standalone": True, "name": "orders-ro"})
                    self.assertEqual(st, 202)
                    self.assertEqual(r2["resource"]["name"], "orders-ro")
                    self.assertIn("replicaOf", r2["resource"]["spec"])

                    # 3. Major upgrade preflight + execute + downgrade rejection
                    st, pre = call("POST", f"/v1/projects/acme/prod/postgres/{pg['id']}/upgrade", {"target_version": "18", "dry_run": True})
                    self.assertEqual(st, 200)
                    self.assertTrue(pre["operation"]["preflight"]["ready"])

                    st, upg = call("POST", f"/v1/projects/acme/prod/postgres/{pg['id']}/upgrade", {"target_version": "18"})
                    self.assertEqual(st, 202)
                    self.assertEqual(upg["resource"]["spec"]["pgVersion"], "18")

                    with self.assertRaises(HTTPError) as ctx:
                        call("POST", f"/v1/projects/acme/prod/postgres/{pg['id']}/upgrade", {"target_version": "16"})
                    self.assertEqual(ctx.exception.code, 400)
                    ctx.exception.close()

                    # 4. Instant VolumeSnapshot fork
                    st, fk = call("POST", f"/v1/projects/acme/prod/postgres/{pg['id']}/fork", {"name": "orders-staging-fork"})
                    self.assertEqual(st, 202)
                    self.assertEqual(fk["resource"]["name"], "orders-staging-fork")
                    self.assertIn("forkFromSnapshot", fk["resource"]["spec"])

                    # 5. Live metrics endpoint
                    st, met = call("GET", f"/v1/projects/acme/prod/postgres/{pg['id']}/metrics")
                    self.assertEqual(st, 200)
                    self.assertEqual(met["endpoints"]["port"], 5432)
                    self.assertIn("roPoolerHost", met["endpoints"])
                finally:
                    srv.shutdown()
                    srv.server_close()


if __name__ == "__main__":
    unittest.main()
