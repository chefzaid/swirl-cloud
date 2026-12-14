#!/usr/bin/env python3
"""Unit and HTTP API tests for real live Kubernetes, Argo CD, and Longhorn operations (TODO §67 B)."""

from __future__ import annotations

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
import live_k8s_ops  # noqa: E402

SPEC = importlib.util.spec_from_file_location("cloud_api_live_test", ROOT / "scripts/cloud-api.py")
cloud_api = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(cloud_api)


def make_mock_k8s():
    calls: list[tuple[str, str, dict | None]] = []

    def transport(method: str, path: str, body: dict | None, content_type: str | None) -> tuple[int, str]:
        calls.append((method, path, body))
        if method == "GET" and path == "/api/v1/nodes":
            return 200, json.dumps({"items": [{
                "metadata": {"name": "node-01"},
                "status": {
                    "conditions": [{"type": "Ready", "status": "True"}],
                    "nodeInfo": {"kubeletVersion": "v1.36.6+k3s1", "osImage": "Ubuntu 26.04", "architecture": "amd64"},
                    "allocatable": {"cpu": "16", "memory": "128Gi"},
                },
            }]})
        if method == "GET" and path.startswith("/apis/apps/v1/") and "deployments" in path:
            return 200, json.dumps({"items": [
                {
                    "metadata": {"namespace": "apps-int", "name": "demo-api", "creationTimestamp": "2026-12-01T00:00:00Z"},
                    "spec": {"replicas": 1, "template": {"spec": {"containers": [{"image": "registry.local/demo:v1@sha256:abc"}]}}},
                    "status": {"readyReplicas": 1, "availableReplicas": 1},
                },
                {
                    "metadata": {"namespace": "apps", "name": "demo-prod", "creationTimestamp": "2026-12-01T00:00:00Z"},
                    "spec": {"replicas": 2, "template": {"spec": {"containers": [{"image": "registry.local/demo:v1@sha256:abc"}]}}},
                    "status": {"readyReplicas": 2, "availableReplicas": 2},
                },
            ]})
        if method == "GET" and path.startswith("/api/v1/") and "/pods" in path and "/log" not in path:
            return 200, json.dumps({"items": [{
                "metadata": {"namespace": "apps-int", "name": "demo-api-0"},
                "spec": {"nodeName": "node-01", "containers": [{"name": "api"}]},
                "status": {"phase": "Running", "startTime": "2026-12-01T00:00:00Z", "containerStatuses": [{"ready": True, "restartCount": 0}]},
            }]})
        if method == "GET" and "/log?" in path:
            return 200, "2026-12-14T15:00:00Z INFO server started on :8080\n"
        if method == "GET" and path == "/apis/external-secrets.io/v1/externalsecrets":
            return 200, json.dumps({"items": [{"metadata": {"namespace": "infra", "name": "vault-es"}, "status": {"conditions": [{"type": "Ready", "status": "True", "reason": "SecretSynced"}]}}]})
        if method == "GET" and path.startswith("/api/v1/events"):
            return 200, json.dumps({"items": []})
        if method == "PATCH" and path.endswith("/deployments/demo-api"):
            return 200, json.dumps({"metadata": {"generation": 4}})
        if method == "PATCH" and path.endswith("/deployments/demo-api/scale"):
            return 200, json.dumps({"spec": {"replicas": body["spec"]["replicas"]}})
        if method == "GET" and path == "/apis/argoproj.io/v1alpha1/namespaces/infra/applications":
            return 200, json.dumps({"items": [{
                "metadata": {"name": "swirl-cloud"},
                "spec": {"project": "default", "source": {"repoURL": "https://git.example.eu/swirl-cloud.git", "targetRevision": "main"}},
                "status": {
                    "sync": {"status": "Synced", "revision": "abcdef1234567890"},
                    "health": {"status": "Healthy"},
                    "operationState": {"phase": "Succeeded", "finishedAt": "2026-12-14T15:00:00Z"},
                    "history": [
                        {"id": 0, "revision": "1111222233334444", "deployedAt": "2026-12-13T15:00:00Z"},
                        {"id": 1, "revision": "abcdef1234567890", "deployedAt": "2026-12-14T15:00:00Z"},
                    ],
                },
            }]})
        if method == "GET" and path == "/apis/argoproj.io/v1alpha1/namespaces/infra/applications/swirl-cloud":
            return 200, json.dumps({
                "metadata": {"name": "swirl-cloud"},
                "status": {"history": [
                    {"id": 0, "revision": "1111222233334444", "deployedAt": "2026-12-13T15:00:00Z"},
                    {"id": 1, "revision": "abcdef1234567890", "deployedAt": "2026-12-14T15:00:00Z"},
                ]},
            })
        if method == "PATCH" and path == "/apis/argoproj.io/v1alpha1/namespaces/infra/applications/swirl-cloud":
            return 200, json.dumps({"status": {"sync": {"status": "Synced"}, "health": {"status": "Healthy"}}})
        if method == "GET" and path == "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backupvolumes":
            return 200, json.dumps({"items": [{"metadata": {"name": "pvc-123"}, "status": {"lastBackupName": "backup-1", "lastBackupAt": "2026-12-14T03:00:00Z", "dataStored": 10485760}}]})
        if method == "GET" and path == "/apis/longhorn.io/v1beta2/namespaces/longhorn-system/backups":
            return 200, json.dumps({"items": [{"metadata": {"name": "backup-1"}, "status": {"volumeName": "pvc-123", "state": "Completed", "backupCreatedAt": "2026-12-14T03:00:00Z", "size": 10485760}}]})
        if method == "GET" and path == "/apis/snapshot.storage.k8s.io/v1/volumesnapshots":
            return 200, json.dumps({"items": []})
        if method == "GET" and path == "/api/v1/persistentvolumeclaims":
            return 200, json.dumps({"items": [{"metadata": {"namespace": "apps-int", "name": "demo-data"}, "spec": {"storageClassName": "longhorn", "volumeName": "pvc-123"}, "status": {"capacity": {"storage": "5Gi"}, "phase": "Bound"}}]})
        if method == "GET" and path == "/api/v1/namespaces/apps-int/persistentvolumeclaims/demo-data":
            return 200, json.dumps({"metadata": {"namespace": "apps-int", "name": "demo-data", "labels": {}}, "spec": {"storageClassName": "longhorn", "volumeName": "pvc-123"}, "status": {"capacity": {"storage": "5Gi"}}})
        if method == "GET" and path == "/api/v1/namespaces/apps-int/persistentvolumeclaims/demo-data-restored-1":
            return 200, json.dumps({"metadata": {"namespace": "apps-int", "name": "demo-data-restored-1", "labels": {"swirl-cloud.io/restore-sandbox": "true"}}})
        if method == "POST" and path == "/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents":
            return 201, json.dumps({"metadata": {"name": body["metadata"]["name"]}})
        if method == "POST" and path == "/api/v1/namespaces/apps-int/persistentvolumeclaims":
            return 201, json.dumps({"metadata": {"name": body["metadata"]["name"]}})
        if method == "DELETE" and path == "/api/v1/namespaces/apps-int/persistentvolumeclaims/demo-data-restored-1":
            return 200, json.dumps({"status": "Success"})
        if method == "POST" and path == "/apis/snapshot.storage.k8s.io/v1/namespaces/apps-int/volumesnapshots":
            return 201, json.dumps({"metadata": {"name": body["metadata"]["name"]}})
        if method == "POST" and path == "/apis/batch/v1/namespaces/apps-int/cronjobs":
            return 201, json.dumps({"kind": "CronJob", "metadata": {"name": body["metadata"]["name"], "resourceVersion": "42"}})
        if method == "GET" and path.startswith("/apis/batch/v1/namespaces/apps-int/cronjobs?labelSelector="):
            return 200, json.dumps({"items": [{"metadata": {"name": "ok-job", "namespace": "apps-int", "labels": {"swirl-cloud.io/managed-by": "cloud-control-plane"}}, "spec": {"schedule": "0 3 * * *"}}]})
        if method == "GET" and path == "/apis/batch/v1/namespaces/apps-int/cronjobs/ok-job":
            return 200, json.dumps({"metadata": {"name": "ok-job", "namespace": "apps-int", "labels": {"swirl-cloud.io/managed-by": "cloud-control-plane"}}})
        if method == "GET" and path == "/apis/batch/v1/namespaces/apps-int/cronjobs/foreign-job":
            return 200, json.dumps({"metadata": {"name": "foreign-job", "namespace": "apps-int", "labels": {}}})
        if method == "DELETE" and path == "/apis/batch/v1/namespaces/apps-int/cronjobs/ok-job":
            return 200, json.dumps({"status": "Success"})
        if method == "GET" and path.startswith("/api/v1/namespaces?labelSelector="):
            return 200, json.dumps({"items": [{"metadata": {"name": "preview-shop-mr-7", "labels": {"swirl-cloud.io/ephemeral-preview": "true", "swirl-cloud.io/preview-app": "shop", "swirl-cloud.io/preview-mr": "7"}}, "status": {"phase": "Active"}}]})
        if method == "POST" and path == "/api/v1/namespaces":
            return 201, json.dumps({"metadata": {"name": body["metadata"]["name"]}})
        if method == "POST" and path.endswith("/resourcequotas"):
            return 201, json.dumps({"metadata": {"name": "preview-quota"}})
        if method == "POST" and path.endswith("/networkpolicies"):
            return 201, json.dumps({"metadata": {"name": "default-deny-ingress"}})
        if method == "GET" and path == "/api/v1/namespaces/preview-shop-mr-7":
            return 200, json.dumps({"metadata": {"name": "preview-shop-mr-7", "labels": {"swirl-cloud.io/ephemeral-preview": "true"}}})
        if method == "DELETE" and path == "/api/v1/namespaces/preview-shop-mr-7":
            return 200, json.dumps({"status": "Success"})
        return 404, json.dumps({"message": f"Unhandled mock path {method} {path}"})

    def exec_transport(ns: str, pod: str, argv: list[str], cont: str | None) -> dict:
        calls.append(("EXEC", f"{ns}/{pod}", {"argv": argv, "container": cont}))
        return {"stdout": f"uid=1000({pod}) cmd={' '.join(argv)}\n", "stderr": "", "exitCode": 0}

    return live_k8s_ops.LiveK8sClient(transport=transport, exec_transport=exec_transport), calls


class LiveK8sOpsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.plane = cp.CloudControlPlane(Path(self.tmp.name) / "cloud.db")
        self.k8s, self.calls = make_mock_k8s()
        self.tokens = {
            "admin-tok": {"actor": "alice@example.eu", "role": "admin"},
            "dev-tok": {"actor": "bob@example.eu", "role": "developer"},
            "viewer-tok": {"actor": "eve@example.eu", "role": "viewer"},
        }
        handler = cloud_api.make_handler(self.plane, self.tokens, live_k8s=self.k8s)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.srv.server_port
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.plane.close()
        self.tmp.cleanup()

    def req(self, method: str, path: str, body: dict | None = None, token: str = "admin-tok") -> tuple[int, dict]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Authorization": f"Bearer {token}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        r = Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=headers, method=method)
        try:
            with urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_live_reads_mutations_guards_and_release_freeze(self) -> None:
        code, me = self.req("GET", "/v1/me")
        self.assertEqual(200, code)
        self.assertTrue(me["live_k8s"])

        code, summ = self.req("GET", "/v1/live/cluster/summary")
        self.assertEqual(200, code, summ)
        self.assertEqual(summ["counts"]["nodesReady"], 1)
        self.assertEqual(summ["counts"]["deploymentsTotal"], 2)

        code, logs = self.req("GET", "/v1/live/pods/apps-int/demo-api-0/logs?tail=50&container=api")
        self.assertEqual(200, code, logs)
        self.assertIn("server started", logs["logs"])

        # Developer can restart and sleep apps-int, but CANNOT sleep prod (apps) or infra
        code, rst = self.req("POST", "/v1/live/workloads/apps-int/demo-api/restart", {}, token="dev-tok")
        self.assertEqual(200, code, rst)
        self.assertEqual(rst["generation"], 4)

        code, slp = self.req("POST", "/v1/live/workloads/apps-int/demo-api/scale", {"replicas": 0}, token="dev-tok")
        self.assertEqual(200, code, slp)
        self.assertEqual(slp["replicas"], 0)

        code, prod_slp = self.req("POST", "/v1/live/workloads/apps/demo-prod/scale", {"replicas": 0}, token="admin-tok")
        self.assertEqual(403, code, prod_slp)

        code, infra_rst = self.req("POST", "/v1/live/workloads/infra/postgres/restart", {}, token="admin-tok")
        self.assertEqual(403, code, infra_rst)

        code, viewer_rst = self.req("POST", "/v1/live/workloads/apps-int/demo-api/restart", {}, token="viewer-tok")
        self.assertEqual(403, code, viewer_rst)

        # Argo CD live list + admin-only sync
        code, argo = self.req("GET", "/v1/live/argocd/applications")
        self.assertEqual(200, code, argo)
        self.assertEqual(argo["applications"][0]["name"], "swirl-cloud")

        code, dev_sync = self.req("POST", "/v1/live/argocd/applications/swirl-cloud/sync", {}, token="dev-tok")
        self.assertEqual(403, code, dev_sync)

        code, ok_sync = self.req("POST", "/v1/live/argocd/applications/swirl-cloud/sync", {"sync": True}, token="admin-tok")
        self.assertEqual(200, code, ok_sync)
        self.assertEqual(ok_sync["refresh"], "hard")

        # Argo CD revision rollback verifies history membership
        code, bad_rb = self.req("POST", "/v1/live/argocd/applications/swirl-cloud/rollback", {"revision": "deadbeef0000"}, token="admin-tok")
        self.assertEqual(400, code, bad_rb)

        code, ok_rb = self.req("POST", "/v1/live/argocd/applications/swirl-cloud/rollback", {"revision": "1111222233334444"}, token="admin-tok")
        self.assertEqual(200, code, ok_rb)
        self.assertEqual(ok_rb["rolledBackTo"], "1111222233334444")

        # Longhorn backups + 1-click CSI snapshot + sandboxed backup restore + safe sandbox delete
        code, bks = self.req("GET", "/v1/live/backups")
        self.assertEqual(200, code, bks)
        self.assertEqual(len(bks["backupVolumes"]), 1)

        code, hist = self.req("GET", "/v1/live/backups/history?volume=pvc-123")
        self.assertEqual(200, code, hist)
        self.assertEqual(hist["backups"][0]["name"], "backup-1")

        code, sn = self.req("POST", "/v1/live/backups/snapshot", {"namespace": "apps-int", "pvc": "demo-data"}, token="admin-tok")
        self.assertEqual(201, code, sn)
        self.assertEqual(sn["sourcePvc"], "demo-data")

        code, infra_rst_bk = self.req("POST", "/v1/live/backups/restore", {"namespace": "infra", "pvc": "postgres", "backupName": "backup-1"}, token="admin-tok")
        self.assertEqual(403, code, infra_rst_bk)

        code, sb_rst = self.req("POST", "/v1/live/backups/restore", {"namespace": "apps-int", "pvc": "demo-data", "backupName": "backup-1"}, token="admin-tok")
        self.assertEqual(201, code, sb_rst)
        self.assertIn("demo-data-restored-", sb_rst["restoredPvc"])

        # Refuse deleting live PVC; allow deleting labeled sandbox PVC
        code, del_live = self.req("DELETE", "/v1/live/backups/sandbox/apps-int/demo-data", token="admin-tok")
        self.assertEqual(403, code, del_live)

        code, del_sb = self.req("DELETE", "/v1/live/backups/sandbox/apps-int/demo-data-restored-1", token="admin-tok")
        self.assertEqual(200, code, del_sb)
        self.assertTrue(del_sb["deleted"])

        # Live CronJob apply enforces PSS restricted
        bad_cj = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "bad-job"}, "spec": {"jobTemplate": {"spec": {"template": {"spec": {}}}}}}
        code, bad_res = self.req("POST", "/v1/live/apply/cronjob", {"namespace": "apps-int", "manifest": bad_cj})
        self.assertEqual(400, code, bad_res)

        good_cj = {
            "apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "ok-job"},
            "spec": {"jobTemplate": {"spec": {"template": {"spec": {"hostUsers": False, "securityContext": {"runAsNonRoot": True}}}}}},
        }
        code, ok_res = self.req("POST", "/v1/live/apply/cronjob", {"namespace": "apps-int", "manifest": good_cj})
        self.assertEqual(200, code, ok_res)
        self.assertEqual(ok_res["action"], "created")

        # List and delete console-managed CronJobs; refuse non-console-managed objects
        code, listed = self.req("GET", "/v1/live/apply/cronjob?namespace=apps-int")
        self.assertEqual(200, code, listed)
        self.assertEqual(listed["items"][0]["name"], "ok-job")

        code, refused_del = self.req("DELETE", "/v1/live/apply/cronjob/apps-int/foreign-job")
        self.assertEqual(403, code, refused_del)

        code, ok_del = self.req("DELETE", "/v1/live/apply/cronjob/apps-int/ok-job")
        self.assertEqual(200, code, ok_del)
        self.assertTrue(ok_del["deleted"])

        # Live ephemeral MR preview namespaces (create + list + delete; refuse non-preview)
        code, prv_c = self.req("POST", "/v1/live/previews", {"app_name": "shop", "mr_number": 7, "ttl_hours": 24}, token="dev-tok")
        self.assertEqual(201, code, prv_c)
        self.assertEqual(prv_c["namespace"], "preview-shop-mr-7")
        self.assertEqual(prv_c["pssProfile"], "restricted")

        code, prv_l = self.req("GET", "/v1/live/previews", token="dev-tok")
        self.assertEqual(200, code, prv_l)
        self.assertEqual(prv_l["previews"][0]["namespace"], "preview-shop-mr-7")

        code, bad_prv_d = self.req("DELETE", "/v1/live/previews/infra", token="admin-tok")
        self.assertEqual(403, code, bad_prv_d)

        code, ok_prv_d = self.req("DELETE", "/v1/live/previews/preview-shop-mr-7", token="dev-tok")
        self.assertEqual(200, code, ok_prv_d)
        self.assertTrue(ok_prv_d["deleted"])

        # Live audited container exec: non-prod allowed for dev; prod requires active dual-person JIT; infra refused
        code, ex_int = self.req("POST", "/v1/live/pods/apps-int/demo-api-0/exec", {"command": "id", "container": "api"}, token="dev-tok")
        self.assertEqual(200, code, ex_int)
        self.assertEqual(ex_int["exitCode"], 0)
        self.assertIn("uid=1000(demo-api-0)", ex_int["stdout"])

        code, ex_infra = self.req("POST", "/v1/live/pods/infra/kafka-0/exec", {"command": "id"}, token="admin-tok")
        self.assertEqual(403, code, ex_infra)

        code, ex_prod_no_jit = self.req("POST", "/v1/live/pods/apps/demo-prod-0/exec", {"command": "id"}, token="dev-tok")
        self.assertEqual(403, code, ex_prod_no_jit)

        # Admin issues dual-person JIT grant for bob (dev-tok) -> bob can now exec in prod!
        code, jit = self.req(
            "POST",
            "/v1/projects/acme/web/exec/jit-grant",
            {"grantee": "bob@example.eu", "reason": "Investigate prod latency", "ttl_minutes": 30},
            token="admin-tok",
        )
        self.assertEqual(201, code, jit)
        gid = jit["grant"]["grant_id"]

        code, ex_prod_ok = self.req(
            "POST",
            "/v1/live/pods/apps/demo-prod-0/exec",
            {"command": "uptime", "jit_grant_id": gid},
            token="dev-tok",
        )
        self.assertEqual(200, code, ex_prod_ok)
        self.assertEqual(ex_prod_ok["exitCode"], 0)

        # Release freeze blocks live mutations
        self.plane.set_release_freeze("acme", "web", env="int", frozen=True, reason="Maintenance", actor="alice@example.eu", role="admin")
        code, frozen = self.req("POST", "/v1/live/workloads/apps-int/demo-api/restart", {}, token="admin-tok")
        self.assertEqual(403, code, frozen)
        self.assertIn("Release Freeze", frozen["error"])

    def test_pod_logs_accept_header_avoids_k8s_406(self) -> None:
        captured: list[dict[str, str]] = []

        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self) -> bytes:
                return b"2026-12-14T15:00:00Z INFO ready\n"

        orig = live_k8s_ops.urlopen

        def fake_urlopen(req, timeout=10, context=None):
            captured.append(dict(req.header_items()))
            return _FakeResp()

        live_k8s_ops.urlopen = fake_urlopen
        try:
            client = live_k8s_ops.LiveK8sClient(api_base="https://127.0.0.1:6443", token="tok")
            res = client.get_pod_logs("infra", "kafka-0", tail_lines=5)
            self.assertIn("ready", res["logs"])
            self.assertEqual(captured[0].get("Accept"), "text/plain, */*")
        finally:
            live_k8s_ops.urlopen = orig


if __name__ == "__main__":
    unittest.main()
