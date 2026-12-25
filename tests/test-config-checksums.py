#!/usr/bin/env python3
"""A pod restarts when a ConfigMap it mounts changes. A process that reads a script
or configuration only at start keeps running the old one otherwise: the host
package scan ran its 2026-11-26 script until 2026-12-05, so the Trivy database
metric added on 2026-11-30 never appeared and TrivyDatabaseStale fired falsely.
"checksum.swirl-cloud.io/<ConfigMap>: pending" on a pod template becomes a hash of
that ConfigMap's data (k8s/templates/resources.yaml); older workloads carry a
hash or version annotation of their own."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
BASE = "publicDomain=example.com,internalDnsZone=internal.example.com,gitopsRepositoryURL=https://example.com/repo.git,cloudflareAccessTeamName=example"
PREFIX = "checksum.swirl-cloud.io/"
# Pod-template annotations that already restart a workload on a configuration change.
OWN_MARKER = re.compile(r"^(swirl-cloud\.io/|checksum/config$|.*/(config|auth|datasources)-(version|revision)$)")
# Mounted ConfigMaps a restart would not help with, or should not follow automatically.
EXEMPT = {
    ("infra/postgres", "postgres-init-script"): "read only when initializing an empty data directory",
    ("infra/gitlab", "gitlab-sso-admin-bootstrap"): "a GitLab restart takes minutes; its scripts run again at the next planned "
                                                     "GitLab update, and readers-sync reads members.json on every pass",
}


def render(chart=ROOT / "k8s", check=True):
    result = subprocess.run(["helm", "template", "swirl-cloud", str(chart), "--set", BASE], capture_output=True, text=True)
    if check and result.returncode:
        raise AssertionError(result.stderr)
    return result if not check else [d for d in yaml.safe_load_all(result.stdout) if d]


def workloads(docs):
    names = {(d["metadata"].get("namespace"), d["metadata"]["name"]) for d in docs if d["kind"] == "ConfigMap"}
    for doc in docs:
        if doc["kind"] not in ("Deployment", "StatefulSet", "DaemonSet"):
            continue
        namespace, template = doc["metadata"].get("namespace"), doc["spec"]["template"]
        mounted = []
        for volume in template["spec"].get("volumes", []):
            sources = [volume] + volume.get("projected", {}).get("sources", [])
            mounted += [s["configMap"]["name"] for s in sources if "configMap" in s and (namespace, s["configMap"]["name"]) in names]
        if mounted:
            yield f"{namespace}/{doc['metadata']['name']}", mounted, template["metadata"].get("annotations") or {}


def config_maps(docs):
    return {d["metadata"]["name"]: {"data": d.get("data") or {}, "binaryData": d.get("binaryData") or {}}
            for d in docs if d["kind"] == "ConfigMap"}


def checksums(docs):
    return {(name, key[len(PREFIX):]): value for name, _, annotations in workloads(docs)
            for key, value in annotations.items() if key.startswith(PREFIX)}


class ConfigChecksums(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = render()

    def test_every_mounted_config_map_restarts_its_pod(self):
        for name, mounted, annotations in workloads(self.docs):
            own = any(OWN_MARKER.match(key) for key in annotations if not key.startswith(PREFIX))
            for config_map in mounted:
                if (name, config_map) in EXEMPT or own:
                    continue
                self.assertIn(PREFIX + config_map, annotations, f"{name} does not restart when {config_map} changes")

    def test_checksums_name_mounted_config_maps_and_are_resolved(self):
        found = checksums(self.docs)
        self.assertLessEqual({"host-package-scan", "k3s-certificates", "credential-age", "vaultwarden",
                              "homepage-config", "portal-gate"},
                             {config_map for _, config_map in found})
        mounts = {name: mounted for name, mounted, _ in workloads(self.docs)}
        for (name, config_map), value in found.items():
            self.assertIn(config_map, mounts[name], f"{name} names {config_map}, which it does not mount")
            self.assertRegex(value, r"^[0-9a-f]{64}$")
        for name in EXEMPT:
            self.assertIn(name[1], mounts.get(name[0], []), f"stale exemption {name}")

    def test_checksum_follows_the_config_map_data_only(self):
        with tempfile.TemporaryDirectory() as work:
            chart = Path(work) / "k8s"
            shutil.copytree(ROOT / "k8s", chart)
            scan = chart / "platform/host-package-scan.yaml"
            text = scan.read_text()
            self.assertIn("    #!/bin/sh\n", text)
            scan.write_text(text.replace("    #!/bin/sh\n", "    #!/bin/sh\n    # changed\n", 1))
            changed = render(chart)
        before, after = checksums(self.docs), checksums(changed)
        maps_before, maps_after = config_maps(self.docs), config_maps(changed)
        self.assertEqual(before.keys(), after.keys())
        for key in before:
            data_changed = maps_before[key[1]] != maps_after[key[1]]
            self.assertEqual(before[key] != after[key], data_changed, key)
        self.assertNotEqual(before[("host-agents/host-package-scan", "host-package-scan")],
                            after[("host-agents/host-package-scan", "host-package-scan")])

    def test_a_marker_without_its_config_map_fails_the_render(self):
        with tempfile.TemporaryDirectory() as work:
            chart = Path(work) / "k8s"
            shutil.copytree(ROOT / "k8s", chart)
            manifest = chart / "platform/credential-age.yaml"
            manifest.write_text(manifest.read_text().replace(PREFIX + "credential-age: pending", PREFIX + "missing: pending", 1))
            result = render(chart, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("names no ConfigMap in this manifest", result.stderr)


if __name__ == "__main__":
    unittest.main()
