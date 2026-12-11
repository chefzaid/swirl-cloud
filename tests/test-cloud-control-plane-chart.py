#!/usr/bin/env python3
"""Tests for the opt-in hardened cloud-control-plane Helm template and stdlib-only runtime."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
BASE_VALUES = {
    "publicDomain": "example.com",
    "internalDnsZone": "internal.example.com",
    "gitopsRepositoryURL": "https://example.com/swirl-cloud.git",
    "cloudflareAccessTeamName": "team",
    "organizationName": "Example",
    "organizationSlug": "example",
}


class CloudControlPlaneChartTests(unittest.TestCase):
    def render(self, overrides):
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump({**BASE_VALUES, **overrides}, f)
            f.flush()
            result = subprocess.run(
                ["helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--namespace", "infra",
                 "--values", f.name, "--show-only", "templates/cloud-control-plane.yaml"],
                capture_output=True, text=True, check=False,
            )
        return result

    def test_disabled_by_default_renders_no_objects(self):
        res = self.render({})
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("could not find template", res.stderr)

    def test_enabled_renders_restricted_hardened_workload_and_network_policies(self):
        res = self.render({"cloudControlPlane": {"enabled": True, "storageSize": "10Gi", "rateLimit": 60}})
        self.assertEqual(res.returncode, 0, res.stderr)
        docs = [d for d in yaml.safe_load_all(res.stdout) if d]
        kinds = {d["kind"] for d in docs}
        self.assertEqual(kinds, {"ServiceAccount", "PersistentVolumeClaim", "Deployment", "Service", "NetworkPolicy"})

        dep = next(d for d in docs if d["kind"] == "Deployment")
        pod_spec = dep["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["automountServiceAccountToken"])
        self.assertEqual(pod_spec["securityContext"]["runAsNonRoot"], True)
        self.assertEqual(pod_spec["securityContext"]["seccompProfile"]["type"], "RuntimeDefault")
        container = pod_spec["containers"][0]
        self.assertIn("@sha256:", container["image"])
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
        self.assertFalse(container["securityContext"]["allowPrivilegeEscalation"])
        self.assertEqual(container["securityContext"]["capabilities"]["drop"], ["ALL"])
        self.assertEqual(dep["spec"]["template"]["metadata"]["annotations"]["prometheus.io/path"], "/v1/metrics")

        pvc = next(d for d in docs if d["kind"] == "PersistentVolumeClaim")
        self.assertEqual(pvc["spec"]["resources"]["requests"]["storage"], "10Gi")

        nps = {d["metadata"]["name"]: d for d in docs if d["kind"] == "NetworkPolicy"}
        self.assertIn("cloud-control-plane-ingress", nps)
        self.assertIn("cloud-control-plane-egress", nps)

    def test_json_catalogue_loads_without_pyyaml(self):
        with tempfile.TemporaryDirectory() as tmp:
            cat_json = Path(tmp) / "cloud-sizes.json"
            cat_json.write_text(json.dumps(yaml.safe_load((ROOT / "config/cloud-sizes.yaml").read_text())))
            code = f"""
import sys
sys.modules['yaml'] = None
sys.path.insert(0, {str(ROOT / 'scripts/lib')!r})
import cloud_sizes, cloud_control_plane as cp
plane = cp.CloudControlPlane({str(Path(tmp) / 'c.db')!r}, catalog_path={str(cat_json)!r})
vm, _ = plane.create_resource(org_id='o', project_id='p', kind='vm', name='v1', size='vm-burstable-1')
plane.reconcile_all()
assert plane.get_resource(vm['id'])['actual_state'] == 'running'
assert 'swirl_cloud_cp_resources' in plane.prometheus_metrics()
plane.close()
"""
            proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
