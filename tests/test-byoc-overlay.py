#!/usr/bin/env python3
"""Tests for the BYOC existing-cluster governance overlay generator (TODO §64)."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]


class ByocOverlayTests(unittest.TestCase):
    def test_render_audit_and_enforce_modes(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/configure-byoc-overlay.py"),
             "--namespaces", "payments,orders", "--mode", "audit"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        docs = [d for d in yaml.safe_load_all(proc.stdout) if d]
        ns = next(d for d in docs if d["kind"] == "Namespace")
        self.assertEqual(ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"], "restricted")
        binding = next(d for d in docs if d["kind"] == "ValidatingAdmissionPolicyBinding")
        self.assertEqual(binding["spec"]["validationActions"], ["Warn", "Audit"])
        self.assertEqual(binding["spec"]["matchResources"]["namespaceSelector"]["matchExpressions"][0]["values"],
                         ["payments", "orders"])
        nps = [d for d in docs if d["kind"] == "NetworkPolicy"]
        self.assertEqual({d["metadata"]["namespace"] for d in nps}, {"payments", "orders"})
        cj = next(d for d in docs if d["kind"] == "CronJob")
        self.assertEqual("Forbid", cj["spec"]["concurrencyPolicy"])
        self.assertEqual(600, cj["spec"]["startingDeadlineSeconds"])
        pod_spec = cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        c0 = pod_spec["containers"][0]
        self.assertIn("@sha256:", c0["image"])
        self.assertTrue(c0["securityContext"]["readOnlyRootFilesystem"])
        cr = next(d for d in docs if d["kind"] == "ClusterRole")
        self.assertFalse(any("secrets" in r["resources"] for r in cr["rules"]))

        proc_enf = subprocess.run(
            [sys.executable, str(ROOT / "scripts/configure-byoc-overlay.py"),
             "--namespaces", "prod", "--mode", "enforce"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc_enf.returncode, 0, proc_enf.stderr)
        docs_enf = [d for d in yaml.safe_load_all(proc_enf.stdout) if d]
        binding_enf = next(d for d in docs_enf if d["kind"] == "ValidatingAdmissionPolicyBinding")
        self.assertEqual(binding_enf["spec"]["validationActions"], ["Deny"])
        vap = next(d for d in docs_enf if d["kind"] == "ValidatingAdmissionPolicy")
        exprs = " ".join(v["expression"] for v in vap["spec"]["validations"])
        self.assertIn("initContainers", exprs)
        self.assertIn("ephemeralContainers", exprs)
        self.assertIn("ExternalName", exprs)
        var_exprs = {v["name"]: v["expression"] for v in vap["spec"].get("variables", [])}
        self.assertIn("Deployment", var_exprs.get("isWorkload", ""))
        self.assertIn("spec.template.spec", var_exprs.get("podSpec", ""))

    def test_rejects_bad_namespace_and_old_kubernetes_cluster(self):
        bad = subprocess.run(
            [sys.executable, str(ROOT / "scripts/configure-byoc-overlay.py"), "--namespaces", "BAD_NS"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(bad.returncode, 1)
        self.assertIn("Invalid Kubernetes namespace", bad.stderr)

        sys_ns = subprocess.run(
            [sys.executable, str(ROOT / "scripts/configure-byoc-overlay.py"), "--namespaces", "kube-system"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(sys_ns.returncode, 1)
        self.assertIn("Reserved Kubernetes system namespace", sys_ns.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "kubectl"
            stub.write_text('#!/usr/bin/env python3\nimport json\nprint(json.dumps({"serverVersion":{"major":"1","minor":"28"}}))\n')
            stub.chmod(0o700)
            old = subprocess.run(
                [sys.executable, str(ROOT / "scripts/configure-byoc-overlay.py"),
                 "--namespaces", "app", "--kubectl", str(stub), "--check-cluster"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(old.returncode, 1)
            self.assertIn("below 1.30", old.stderr)


if __name__ == "__main__":
    unittest.main()
