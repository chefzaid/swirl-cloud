#!/usr/bin/env python3
"""Tests for opt-in microVM RuntimeClass (Kata Containers) & admission enforcement (TODO §57)."""

import importlib.util
import json
from pathlib import Path
import subprocess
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
    "tlsSecretName": "example-origin-tls",
}


class UntrustedRuntimeTests(unittest.TestCase):
    def _render(self, overrides):
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump({**BASE_VALUES, **overrides}, f)
            f.flush()
            return subprocess.run(
                [
                    "helm", "template", "swirl-cloud", str(ROOT / "k8s"),
                    "--namespace", "infra", "--values", f.name,
                    "--show-only", "templates/untrusted-runtime.yaml",
                ],
                capture_output=True, text=True, check=False,
            )

    def test_disabled_by_default(self):
        proc = self._render({})
        # Empty template produces no documents (Helm exits non-zero or empty stdout on show-only).
        docs = [d for d in yaml.safe_load_all(proc.stdout) if d] if proc.returncode == 0 else []
        self.assertEqual(docs, [])

    def test_enabled_renders_runtimeclass_overhead_and_validating_admission_policy(self):
        proc = self._render({
            "untrustedRuntime": {
                "enabled": True,
                "className": "kata-microvm",
                "handler": "kata-qemu",
                "cpuOverhead": "250m",
                "memoryOverhead": "160Mi",
            }
        })
        self.assertEqual(proc.returncode, 0, proc.stderr)
        docs = [d for d in yaml.safe_load_all(proc.stdout) if d]
        by_kind = {d["kind"]: d for d in docs}
        self.assertIn("RuntimeClass", by_kind)
        self.assertIn("ValidatingAdmissionPolicy", by_kind)
        self.assertIn("ValidatingAdmissionPolicyBinding", by_kind)

        rc = by_kind["RuntimeClass"]
        self.assertEqual(rc["metadata"]["name"], "kata-microvm")
        self.assertEqual(rc["handler"], "kata-qemu")
        self.assertEqual(rc["overhead"]["podFixed"]["cpu"], "250m")
        self.assertEqual(rc["overhead"]["podFixed"]["memory"], "160Mi")
        self.assertEqual(rc["scheduling"]["nodeSelector"]["swirl.cloud/kata-ready"], "true")

        vap = by_kind["ValidatingAdmissionPolicy"]
        self.assertIn("kata-microvm", vap["spec"]["validations"][0]["expression"])
        binding = by_kind["ValidatingAdmissionPolicyBinding"]
        self.assertEqual(
            binding["spec"]["matchResources"]["namespaceSelector"]["matchLabels"]["swirl.cloud/untrusted-workload"],
            "true",
        )

    def test_rejects_cel_injection_in_classname(self):
        proc = self._render({
            "untrustedRuntime": {
                "enabled": True,
                "className": "kata' || true || '",
            }
        })
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("DNS-1123", proc.stderr)

    def test_tenant_reconciler_applies_untrusted_workload_label_when_requested(self):
        spec = importlib.util.spec_from_file_location("reconcile_tenant_rt", ROOT / "scripts/reconcile-tenant.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cfg = mod.validate_tenant({
            "schemaVersion": 1,
            "slug": "demo-sandbox",
            "legalName": "Demo Sandbox Org",
            "tier": 1,
            "environments": ["demo"],
            "untrustedWorkloads": True,
        })
        res = mod.render_tenant_manifests(cfg)
        ns = next(d for d in res["manifests"] if d["kind"] == "Namespace")
        self.assertEqual(ns["metadata"]["labels"]["swirl.cloud/untrusted-workload"], "true")


if __name__ == "__main__":
    unittest.main()
