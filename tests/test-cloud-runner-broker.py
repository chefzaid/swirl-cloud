#!/usr/bin/env python3
"""Tests for Ephemeral GitHub Actions Runner Broker, actions/cache v2 server, and VM image sync."""

import hashlib
import hmac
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

import cloud_runner_broker as rb


def _load_mod(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestRunnerBrokerAndVmImageSync(unittest.TestCase):
    def test_webhook_lifecycle_and_actions_cache(self):
        srv_mod = _load_mod("cloud_runner_broker_srv", "scripts/cloud-runner-broker.py")
        provisioned = []
        destroyed = []

        def fake_prov(**kw):
            rid = f"run_{kw['spec']['githubJobId']}"
            provisioned.append((rid, kw))
            return rid

        def fake_dest(**kw):
            destroyed.append(kw)

        secret = "test-gh-webhook-secret"
        with tempfile.TemporaryDirectory() as tmp:
            store = rb.RunnerBrokerStore(Path(tmp) / "broker.db", Path(tmp) / "cache")
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), srv_mod.make_broker_handler(
                store, webhook_secret=secret, org_id="acme", project_id="ci",
                provision_fn=fake_prov, destroy_fn=fake_dest,
                public_cache_url="http://127.0.0.1:1",
            ))
            port = srv.server_address[1]
            # Rebind public_cache_url to actual ephemeral port
            srv.RequestHandlerClass = srv_mod.make_broker_handler(
                store, webhook_secret=secret, org_id="acme", project_id="ci",
                provision_fn=fake_prov, destroy_fn=fake_dest,
                public_cache_url=f"http://127.0.0.1:{port}",
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                def sign(raw: bytes) -> str:
                    return "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()

                # 1. Invalid signature rejected with 401
                bad_req = Request(
                    f"http://127.0.0.1:{port}/webhooks/github", method="POST",
                    data=b"{}", headers={"X-GitHub-Event": "workflow_job", "X-Hub-Signature-256": "sha256=deadbeef"},
                )
                with self.assertRaises(HTTPError) as ctx:
                    urlopen(bad_req, timeout=5)
                self.assertEqual(ctx.exception.code, 401)
                ctx.exception.close()

                # 2. Queued job spawns ephemeral swirl-4c-8g runner
                ev_q = json.dumps({
                    "action": "queued",
                    "repository": {"full_name": "acme/web"},
                    "workflow_job": {"id": 99123, "labels": ["self-hosted", "swirl-4c-8g"]},
                }).encode()
                with urlopen(Request(
                    f"http://127.0.0.1:{port}/webhooks/github", method="POST", data=ev_q,
                    headers={"X-GitHub-Event": "workflow_job", "X-Hub-Signature-256": sign(ev_q)},
                ), timeout=5) as r:
                    out_q = json.loads(r.read().decode())
                self.assertEqual(out_q["action"], "provisioned")
                self.assertEqual(out_q["size"], "runner-4c-8g")
                self.assertEqual(len(provisioned), 1)

                # 3. Completed job destroys ephemeral runner
                ev_c = json.dumps({
                    "action": "completed",
                    "repository": {"full_name": "acme/web"},
                    "workflow_job": {"id": 99123, "labels": ["swirl-4c-8g"]},
                }).encode()
                with urlopen(Request(
                    f"http://127.0.0.1:{port}/webhooks/github", method="POST", data=ev_c,
                    headers={"X-GitHub-Event": "workflow_job", "X-Hub-Signature-256": sign(ev_c)},
                ), timeout=5) as r:
                    out_c = json.loads(r.read().decode())
                self.assertEqual(out_c["action"], "destroyed")
                self.assertEqual(len(destroyed), 1)

                # 4. actions/cache v2 reserve -> upload chunk -> commit -> lookup -> download
                with urlopen(Request(
                    f"http://127.0.0.1:{port}/_apis/artifactcache/caches", method="POST",
                    data=json.dumps({"key": "npm-linux-abc123", "version": "v1"}).encode(),
                    headers={"Content-Type": "application/json"},
                ), timeout=5) as r:
                    cid = json.loads(r.read().decode())["cacheId"]

                payload = b"cached-node-modules-tar-zst-bytes"
                with urlopen(Request(
                    f"http://127.0.0.1:{port}/_apis/artifactcache/caches/{cid}", method="PATCH",
                    data=payload, headers={"Content-Range": f"bytes 0-{len(payload) - 1}/{len(payload)}"},
                ), timeout=5) as r:
                    self.assertEqual(r.status, 204)

                with urlopen(Request(
                    f"http://127.0.0.1:{port}/_apis/artifactcache/caches/{cid}", method="POST", data=b"{}",
                ), timeout=5) as r:
                    commit = json.loads(r.read().decode())
                self.assertEqual(commit["size_bytes"], len(payload))

                # Prefix lookup
                with urlopen(f"http://127.0.0.1:{port}/_apis/artifactcache/cache?keys=npm-linux-xyz,npm-linux-&version=v1", timeout=5) as r:
                    hit = json.loads(r.read().decode())
                self.assertEqual(hit["cacheKey"], "npm-linux-abc123")

                with urlopen(hit["archiveLocation"], timeout=5) as r:
                    downloaded = r.read()
                self.assertEqual(downloaded, payload)

                # Prometheus metrics check
                with urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as r:
                    prom = r.read().decode()
                self.assertIn("swirl_actions_cache_hits_total 1", prom)
                self.assertIn("swirl_runner_broker_completed_total 1", prom)
            finally:
                srv.shutdown()
                srv.server_close()
                store.close()

    def test_vm_image_sync_checksum_parser_and_cdi_render(self):
        sync_mod = _load_mod("sync_vm_images", "scripts/sync-vm-images.py")
        sample = (
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef *noble-server-cloudimg-amd64.img\n"
            "SHA256 (AlmaLinux-9-GenericCloud-latest.x86_64.qcow2) = "
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\n"
        )
        self.assertEqual(
            sync_mod.parse_checksum_manifest(sample, "noble-server-cloudimg-amd64.img"),
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        self.assertEqual(
            sync_mod.parse_checksum_manifest(sample, "AlmaLinux-9-GenericCloud-latest.x86_64.qcow2"),
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
        )
        import yaml
        cat = yaml.safe_load((ROOT / "config" / "vm-images.yaml").read_text())
        docs = sync_mod.render_cdi_manifests(cat, arch="x86_64", only_ids={"ubuntu-24.04-lts"})
        kinds = [d["kind"] for d in docs]
        self.assertEqual(kinds, ["Namespace", "Role", "RoleBinding", "DataVolume", "DataSource"])
        dv = next(d for d in docs if d["kind"] == "DataVolume")
        self.assertEqual(dv["metadata"]["labels"].get("swirl-cloud.io/volume-backup"), "excluded")

    def test_runner_broker_helm_template_renders_hardened(self):
        import subprocess
        import yaml

        vals = {
            "publicDomain": "example.eu",
            "internalDnsZone": "example.internal",
            "gitopsRepositoryURL": "https://git.example.eu/acme/platform.git",
            "cloudflareAccessTeamName": "acme",
            "organizationName": "Acme",
            "organizationSlug": "acme",
            "tlsSecretName": "acme-tls",
            "runnerBroker": {"enabled": True},
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump(vals, f)
            f.flush()
            out = subprocess.check_output(
                [
                    "helm", "template", "swirl-cloud", str(ROOT / "k8s"),
                    "--namespace", "infra", "--values", f.name,
                    "--show-only", "templates/runner-broker.yaml",
                ],
                text=True,
            )
        docs = [d for d in yaml.safe_load_all(out) if d]
        kinds = {d["kind"] for d in docs}
        self.assertEqual(kinds, {"ExternalSecret", "Service", "StatefulSet", "Ingress", "NetworkPolicy"})
        sts = next(d for d in docs if d["kind"] == "StatefulSet")
        pod_spec = sts["spec"]["template"]["spec"]
        self.assertEqual(pod_spec["priorityClassName"], "platform-standard")
        self.assertFalse(pod_spec["hostUsers"])
        env_map = {e["name"]: e["value"] for e in pod_spec["containers"][0]["env"]}
        self.assertEqual(env_map["PYTHONPATH"], "/app:/app/libs.zip:/app-docs:/app-docs/docs-libs.zip")
        self.assertFalse(pod_spec["automountServiceAccountToken"])
        self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])
        self.assertEqual(pod_spec["securityContext"]["seccompProfile"]["type"], "RuntimeDefault")
        c = pod_spec["containers"][0]
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        self.assertFalse(c["securityContext"]["allowPrivilegeEscalation"])
        self.assertEqual(c["securityContext"]["capabilities"]["drop"], ["ALL"])
        self.assertGreaterEqual(c["livenessProbe"]["timeoutSeconds"], 5)
        self.assertGreaterEqual(c["livenessProbe"]["periodSeconds"] * c["livenessProbe"]["failureThreshold"], 60)
        vct = sts["spec"]["volumeClaimTemplates"][0]
        self.assertEqual(vct["metadata"]["labels"].get("swirl-cloud.io/volume-backup"), "excluded")
        ing = next(d for d in docs if d["kind"] == "Ingress")
        ann = ing["metadata"]["annotations"]
        self.assertEqual(ann.get("swirl-cloud.io/availability-probe"), "false")
        self.assertEqual(ann.get("swirl-cloud.io/page-probe"), "off")


if __name__ == "__main__":
    unittest.main()
