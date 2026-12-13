#!/usr/bin/env python3
"""Guard GitLab Container Registry metrics, RBAC and digest-protected retention
(TODO §12): the registry exposes its Prometheus metrics on port 5001 for
infra/prometheus only (never cross-namespace clients), the retention CronJob
reads only workload specs (no Secrets or writes), disables GitLab's blind
tag-only expiration policy, and protects deployed and rollback tags/digests."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlparse

import yaml

ROOT = Path(__file__).resolve().parents[1]
RETENTION_MANIFEST = ROOT / "k8s/platform/gitlab-registry-retention.yaml"
GITLAB_MANIFEST = ROOT / "k8s/platform/gitlab.yaml"
PROMETHEUS_CONFIG = ROOT / "k8s/files/prometheus/prometheus.yml"
DASHBOARD = ROOT / "k8s/files/dashboards/gitlab-delivery.json"


def load_docs(path):
    return [doc for doc in yaml.safe_load_all(path.read_text()) if doc]


class RegistryRetentionManifestTests(unittest.TestCase):
    def setUp(self):
        self.retention_docs = load_docs(RETENTION_MANIFEST)
        self.gitlab_docs = load_docs(GITLAB_MANIFEST)

    def test_registry_debug_metrics_wired_and_scraped(self):
        deploy = next(d for d in self.gitlab_docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "gitlab")
        container = next(c for c in deploy["spec"]["template"]["spec"]["containers"] if c["name"] == "gitlab")
        omnibus = next(e["value"] for e in container["env"] if e["name"] == "GITLAB_OMNIBUS_CONFIG")
        self.assertIn("registry['debug_addr'] = '0.0.0.0:5001'", omnibus)
        ports = {p["name"]: p["containerPort"] for p in container["ports"]}
        self.assertEqual(5001, ports.get("reg-metrics"))

        # The registry metrics port must not be exposed on the Service (Prometheus scrapes the pod directly).
        for svc in (d for d in self.gitlab_docs if d["kind"] == "Service"):
            svc_ports = {p["port"] for p in svc["spec"]["ports"]}
            self.assertNotIn(5001, svc_ports, f"Service {svc['metadata']['name']} must not expose debug port 5001")

        prom = yaml.safe_load(PROMETHEUS_CONFIG.read_text())
        jobs = {j["job_name"]: j for j in prom["scrape_configs"]}
        self.assertIn("gitlab-registry", jobs)
        keeps = [r["regex"] for r in jobs["gitlab-registry"]["relabel_configs"] if r.get("action") == "keep"]
        self.assertIn("gitlab;gitlab;reg-metrics", keeps)

        dashboard = json.loads(DASHBOARD.read_text())
        exprs = [t["expr"] for p in dashboard["panels"] for t in p.get("targets", [])]
        self.assertTrue(any('job="gitlab-registry"' in e for e in exprs))
        self.assertTrue(any("registry_gc_runs_total" in e for e in exprs))

    def test_retention_rbac_is_read_only_workloads(self):
        role = next(d for d in self.retention_docs if d["kind"] == "ClusterRole" and d["metadata"]["name"] == "gitlab-registry-retention")
        binding = next(d for d in self.retention_docs if d["kind"] == "ClusterRoleBinding" and d["metadata"]["name"] == "gitlab-registry-retention")
        self.assertEqual("gitlab-registry-retention", binding["roleRef"]["name"])
        self.assertEqual([{"kind": "ServiceAccount", "name": "gitlab-registry-retention", "namespace": "infra"}], binding["subjects"])

        allowed_resources = {
            ("", "pods"),
            ("apps", "deployments"),
            ("apps", "replicasets"),
            ("apps", "statefulsets"),
            ("apps", "daemonsets"),
            ("batch", "cronjobs"),
        }
        seen = set()
        for rule in role["rules"]:
            self.assertEqual({"get", "list"}, set(rule["verbs"]), "retention ClusterRole must be read-only")
            for group in rule["apiGroups"]:
                for res in rule["resources"]:
                    self.assertNotIn(res, {"secrets", "configmaps"}, "retention must not read Secrets or ConfigMaps")
                    seen.add((group, res))
        self.assertEqual(allowed_resources, seen)

    def test_retention_cronjob_env_and_egress(self):
        cj = next(d for d in self.retention_docs if d["kind"] == "CronJob" and d["metadata"]["name"] == "gitlab-registry-retention")
        pod_spec = cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]
        self.assertEqual("gitlab-registry-retention", pod_spec["serviceAccountName"])
        self.assertTrue(pod_spec["automountServiceAccountToken"])
        env = {e["name"]: e.get("value") for e in pod_spec["containers"][0]["env"]}
        self.assertEqual("registry.__PUBLIC_DOMAIN__", env["REGISTRY_HOST"])
        self.assertGreaterEqual(int(env["ROLLBACK_REVISIONS"]), 2)
        self.assertGreaterEqual(int(env["KEEP_RECENT_TAGS"]), 1)

        policy = next(d for d in self.retention_docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "gitlab-registry-retention-egress")
        egress_ports = {(p["port"], p["protocol"]) for rule in policy["spec"]["egress"] for p in rule.get("ports", [])}
        self.assertIn((6443, "TCP"), egress_ports)
        self.assertIn((80, "TCP"), egress_ports)


@unittest.skipUnless(shutil.which("ruby"), "ruby interpreter not installed in this environment")
class CleanupScriptBehaviorTests(unittest.TestCase):
    """End-to-end tests of cleanup.rb against stubbed Kubernetes and GitLab HTTP servers."""

    def setUp(self):
        docs = load_docs(RETENTION_MANIFEST)
        cm = next(d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "gitlab-registry-retention")
        self.tmpdir = tempfile.TemporaryDirectory()
        self.script = Path(self.tmpdir.name) / "cleanup.rb"
        self.script.write_text(cm["data"]["cleanup.rb"])
        self.token_file = Path(self.tmpdir.name) / "token"
        self.token_file.write_text("kube-test-token")

    def tearDown(self):
        self.tmpdir.cleanup()

    def _run_cleanup(self, kube_routes, gitlab_state, extra_env=None):
        deleted_tags = []
        policy_updates = []

        class KubeHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                path = urlparse(self.path).path
                if path not in kube_routes:
                    self.send_response(500)
                    self.end_headers()
                    return
                body = json.dumps({"items": kube_routes[path]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        class GitLabHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                parsed = urlparse(self.path)
                path = parsed.path
                if path == "/api/v4/version":
                    self._json({"version": "19.6.2"})
                elif path == "/api/v4/groups/swirl/projects":
                    self._json(gitlab_state["projects"])
                elif path.endswith("/registry/repositories"):
                    pid = int(path.split("/")[4])
                    self._json(gitlab_state["repos"].get(pid, []))
                elif path.endswith("/tags"):
                    parts = path.split("/")
                    rid = int(parts[7])
                    self._json([{"name": t["name"]} for t in gitlab_state["tags"].get(rid, [])])
                elif "/tags/" in path:
                    parts = path.split("/")
                    rid = int(parts[7])
                    tname = parts[9]
                    match = next((t for t in gitlab_state["tags"].get(rid, []) if t["name"] == tname), None)
                    if match:
                        self._json(match)
                    else:
                        self.send_response(404)
                        self.end_headers()
                elif path.endswith("/packages"):
                    self._json([])
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_PUT(self):
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode())
                policy_updates.append((urlparse(self.path).path, payload))
                self._json({})

            def do_DELETE(self):
                deleted_tags.append(urlparse(self.path).path)
                self.send_response(204)
                self.end_headers()

            def _json(self, obj):
                body = json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        ks = HTTPServer(("127.0.0.1", 0), KubeHandler)
        gs = HTTPServer(("127.0.0.1", 0), GitLabHandler)
        kt = threading.Thread(target=ks.serve_forever, daemon=True)
        gt = threading.Thread(target=gs.serve_forever, daemon=True)
        kt.start()
        gt.start()
        try:
            env = {
                "PATH": "/usr/bin:/bin",
                "GITLAB_API_URL": f"http://127.0.0.1:{gs.server_port}/api/v4",
                "GITLAB_TOKEN": "gl-test-token",
                "GITLAB_GROUP_PATH": "swirl",
                "REGISTRY_HOST": "registry.example.com",
                "KUBE_API_URL": f"http://127.0.0.1:{ks.server_port}",
                "KUBE_TOKEN_FILE": str(self.token_file),
                "IMAGE_RETENTION_DAYS": "60",
                "KEEP_RECENT_TAGS": "2",
                "CACHE_KEEP_RECENT_TAGS": "1",
                "ROLLBACK_REVISIONS": "2",
                "RETENTION_DAYS": "1095",
            }
            if extra_env:
                env.update(extra_env)
            proc = subprocess.run(["ruby", str(self.script)], env=env, capture_output=True, text=True, check=False)
            return proc, deleted_tags, policy_updates
        finally:
            ks.shutdown()
            gs.shutdown()
            ks.server_close()
            gs.server_close()

    def test_protects_deployed_digests_and_rollbacks_and_prunes_expired(self):
        d_active = "sha256:" + "a" * 64
        d_rollback = "sha256:" + "b" * 64
        d_old = "sha256:" + "c" * 64
        d_recent1 = "sha256:" + "d" * 64
        d_recent2 = "sha256:" + "e" * 64
        kube = {
            "/api/v1/pods": [{
                "spec": {"containers": [{"image": f"registry.example.com/swirl/app@{d_active}"}]},
                "status": {"containerStatuses": [{"image": f"registry.example.com/swirl/app@{d_active}", "imageID": f"registry.example.com/swirl/app@{d_active}"}]},
            }],
            "/apis/apps/v1/deployments": [],
            "/apis/apps/v1/statefulsets": [],
            "/apis/apps/v1/daemonsets": [],
            "/apis/batch/v1/cronjobs": [],
            "/apis/apps/v1/replicasets": [
                {"metadata": {"namespace": "apps", "name": "app-r3", "annotations": {"deployment.kubernetes.io/revision": "3"}, "ownerReferences": [{"kind": "Deployment", "name": "app"}]},
                 "spec": {"replicas": 1, "template": {"spec": {"containers": [{"image": f"registry.example.com/swirl/app@{d_active}"}]}}}},
                {"metadata": {"namespace": "apps", "name": "app-r2", "annotations": {"deployment.kubernetes.io/revision": "2"}, "ownerReferences": [{"kind": "Deployment", "name": "app"}]},
                 "spec": {"replicas": 0, "template": {"spec": {"containers": [{"image": f"registry.example.com/swirl/app:v-rollback@{d_rollback}"}]}}}},
                {"metadata": {"namespace": "apps", "name": "app-r1", "annotations": {"deployment.kubernetes.io/revision": "1"}, "ownerReferences": [{"kind": "Deployment", "name": "app"}]},
                 "spec": {"replicas": 0, "template": {"spec": {"containers": [{"image": f"registry.example.com/swirl/app:v-expired@{d_old}"}]}}}},
            ],
        }
        gitlab = {
            "projects": [{"id": 10, "path_with_namespace": "swirl/app", "container_registry_enabled": True, "packages_enabled": False}],
            "repos": {10: [{"id": 100, "path": "swirl/app"}]},
            "tags": {100: [
                {"name": "v-recent-2", "digest": d_recent2, "created_at": "2020-01-05T00:00:00Z"},
                {"name": "v-recent-1", "digest": d_recent1, "created_at": "2020-01-04T00:00:00Z"},
                {"name": "v-active-by-digest", "digest": d_active, "created_at": "2020-01-03T00:00:00Z"},
                {"name": "v-rollback", "digest": d_rollback, "created_at": "2020-01-02T00:00:00Z"},
                {"name": "v-expired", "digest": d_old, "created_at": "2020-01-01T00:00:00Z"},
            ]},
        }
        proc, deleted, updates = self._run_cleanup(kube, gitlab)
        self.assertEqual(0, proc.returncode, proc.stderr)
        self.assertEqual(["/api/v4/projects/10/registry/repositories/100/tags/v-expired"], deleted)
        self.assertFalse(updates[0][1]["container_expiration_policy_attributes"]["enabled"])

    def test_fails_closed_when_kube_api_errors(self):
        gitlab = {
            "projects": [{"id": 10, "path_with_namespace": "swirl/app", "container_registry_enabled": True, "packages_enabled": False}],
            "repos": {10: [{"id": 100, "path": "swirl/app"}]},
            "tags": {100: [{"name": "old", "digest": "sha256:" + "1" * 64, "created_at": "2020-01-01T00:00:00Z"}]},
        }
        proc, deleted, updates = self._run_cleanup({}, gitlab)
        self.assertNotEqual(0, proc.returncode)
        self.assertEqual([], deleted)
        self.assertEqual([], updates)


if __name__ == "__main__":
    unittest.main()
