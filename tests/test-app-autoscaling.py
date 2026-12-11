#!/usr/bin/env python3
"""Tests for bounded autoscaling (HPA + InPlacePodVerticalScaling) in compile-app-contract.py (TODO §56)."""

import importlib.util
from pathlib import Path
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/compile-app-contract.py"


def load_compiler():
    spec = importlib.util.spec_from_file_location("compile_app_as", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class BoundedAutoscalingTests(unittest.TestCase):
    def test_emits_bounded_hpa_inplace_resize_policy_and_pdb(self):
        mod = load_compiler()
        with tempfile.TemporaryDirectory() as tmp:
            contract = Path(tmp) / "swirl-app.yaml"
            out = Path(tmp) / "out"
            contract.write_text(yaml.safe_dump({
                "schemaVersion": 1,
                "name": "elastic-api",
                "image": "registry.internal/team/elastic-api:1.2.0",
                "port": 8080,
                "healthPath": "/healthz",
                "environments": ["int", "prod"],
                "autoscaling": {
                    "minReplicas": 2,
                    "maxReplicas": 8,
                    "targetCpuUtilization": 70,
                    "maxCpu": "2",
                    "maxMemory": "2Gi",
                    "inPlaceResize": True,
                },
            }), encoding="utf-8")

            mod.compile_contract_to_dir(contract, out)
            prod_docs = list(yaml.safe_load_all((out / "environments/prod/manifests.yaml").read_text(encoding="utf-8")))
            by_kind = {d["kind"]: d for d in prod_docs}

            self.assertIn("HorizontalPodAutoscaler", by_kind)
            self.assertIn("PodDisruptionBudget", by_kind)
            hpa = by_kind["HorizontalPodAutoscaler"]
            self.assertEqual(hpa["spec"]["minReplicas"], 2)
            self.assertEqual(hpa["spec"]["maxReplicas"], 8)
            self.assertEqual(hpa["spec"]["behavior"]["scaleDown"]["stabilizationWindowSeconds"], 300)

            dep = by_kind["Deployment"]
            self.assertEqual(dep["metadata"]["annotations"]["swirl.cloud/autoscaling-max-cpu"], "2")
            self.assertEqual(dep["metadata"]["annotations"]["swirl.cloud/autoscaling-max-memory"], "2Gi")
            self.assertEqual(dep["metadata"]["annotations"]["swirl.cloud/autoscaling-mode"], "InPlaceOrRecreate")
            c = dep["spec"]["template"]["spec"]["containers"][0]
            self.assertEqual(
                c["resizePolicy"],
                [
                    {"resourceName": "cpu", "restartPolicy": "NotRequired"},
                    {"resourceName": "memory", "restartPolicy": "NotRequired"},
                ],
            )

    def test_rejects_invalid_autoscaling_bounds(self):
        mod = load_compiler()
        base = {
            "schemaVersion": 1,
            "name": "bad-as",
            "image": "registry.internal/app:1.0.0",
            "port": 8080,
            "healthPath": "/healthz",
        }
        with self.assertRaises(mod.AppContractError):
            mod.validate_contract({**base, "autoscaling": {"minReplicas": 5, "maxReplicas": 2}})
        with self.assertRaises(mod.AppContractError):
            mod.validate_contract({**base, "autoscaling": {"minReplicas": 1, "maxReplicas": 200}})
        with self.assertRaises(mod.AppContractError):
            mod.validate_contract({**base, "autoscaling": {"targetCpuUtilization": 10}})


if __name__ == "__main__":
    unittest.main()
