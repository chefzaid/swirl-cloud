#!/usr/bin/env python3
"""Tests for scripts/compile-app-contract.py (one-file app contract compiler, TODO §64)."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/compile-app-contract.py"


def load_compiler():
    spec = importlib.util.spec_from_file_location("compile_app_contract", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SAMPLE_CONTRACT = """schemaVersion: 1
name: sample-shop
image: registry.example.internal/team/sample-shop:1.4.2@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
port: 8080
healthPath: /actuator/health
environments: [int, uat, prod]
replicas:
  int: 1
  uat: 2
  prod: 3
data: [postgres, redis, kafka]
mail: true
tracing: true
env:
  APP_MODE: production
"""


class AppContractCompilerTests(unittest.TestCase):
    def test_compiles_compact_contract_to_pss_restricted_manifests_and_v2_onboarding(self):
        with tempfile.TemporaryDirectory() as tmp:
            contract = Path(tmp) / "swirl-app.yaml"
            out = Path(tmp) / "out"
            contract.write_text(SAMPLE_CONTRACT, encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, str(SCRIPT), str(contract), "--output", str(out), "--domain", "apps.corp.example", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            summary = json.loads(proc.stdout)
            self.assertTrue(summary["compactUnder30Lines"])
            self.assertLessEqual(summary["lineCount"], 20)

            onboarding = json.loads((out / "infra/onboarding.json").read_text(encoding="utf-8"))
            self.assertEqual(onboarding["version"], 2)
            self.assertEqual(onboarding["deployment"]["dataServices"], ["postgres", "redis", "kafka"])
            self.assertTrue(onboarding["deployment"]["mail"])
            self.assertEqual(onboarding["deployment"]["observability"], {"tracing": True})

            prod_docs = list(yaml.safe_load_all((out / "environments/prod/manifests.yaml").read_text(encoding="utf-8")))
            by_kind = {}
            for d in prod_docs:
                by_kind.setdefault(d["kind"], []).append(d)

            self.assertIn("ServiceAccount", by_kind)
            self.assertFalse(by_kind["ServiceAccount"][0]["automountServiceAccountToken"])
            dep = by_kind["Deployment"][0]
            self.assertEqual(dep["spec"]["replicas"], 3)
            self.assertEqual(dep["spec"]["template"]["spec"]["priorityClassName"], "production")
            sc = dep["spec"]["template"]["spec"]["containers"][0]["securityContext"]
            self.assertTrue(sc["runAsNonRoot"])
            self.assertTrue(sc["readOnlyRootFilesystem"])
            self.assertFalse(sc["allowPrivilegeEscalation"])
            self.assertEqual(sc["capabilities"]["drop"], ["ALL"])
            self.assertEqual(sc["seccompProfile"]["type"], "RuntimeDefault")

            # PDB created for prod (replicas=3) and uat (replicas=2), omitted for int (replicas=1)
            self.assertIn("PodDisruptionBudget", by_kind)
            int_docs = list(yaml.safe_load_all((out / "environments/int/manifests.yaml").read_text(encoding="utf-8")))
            self.assertFalse(any(d["kind"] == "PodDisruptionBudget" for d in int_docs))

            # 5 ExternalSecrets: postgres, redis, kafka, mail, observability
            self.assertEqual(len(by_kind["ExternalSecret"]), 5)
            # Default-deny NetworkPolicy present
            netpol = by_kind["NetworkPolicy"][0]
            self.assertEqual(netpol["spec"]["policyTypes"], ["Ingress", "Egress"])

            # Default namespace-pinned PrometheusRule alerts generated automatically
            self.assertIn("PrometheusRule", by_kind)
            pr = by_kind["PrometheusRule"][0]
            rules = pr["spec"]["groups"][0]["rules"]
            self.assertEqual(
                ["AppPodsCrashLooping", "AppDeploymentReplicasUnavailable", "AppContainerHighMemory"],
                [r["alert"] for r in rules],
            )
            for r in rules:
                self.assertIn('namespace="apps-sample-shop-prod"', r["expr"])

            # Argo CD Applications: automated sync only on int, manual promotion on uat/prod
            argo_int = yaml.safe_load((out / "argocd/sample-shop-int.yaml").read_text(encoding="utf-8"))
            argo_prod = yaml.safe_load((out / "argocd/sample-shop-prod.yaml").read_text(encoding="utf-8"))
            self.assertIsNotNone(argo_int["spec"]["syncPolicy"]["automated"])
            self.assertIsNone(argo_prod["spec"]["syncPolicy"]["automated"])

    def test_gateway_api_mode_emits_httproute(self):
        with tempfile.TemporaryDirectory() as tmp:
            contract = Path(tmp) / "swirl-app.yaml"
            out = Path(tmp) / "out"
            contract.write_text(SAMPLE_CONTRACT, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), str(contract), "--output", str(out), "--gateway-api"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            prod_docs = list(yaml.safe_load_all((out / "environments/prod/manifests.yaml").read_text(encoding="utf-8")))
            routes = [d for d in prod_docs if d["kind"] == "HTTPRoute"]
            self.assertEqual(len(routes), 1)
            self.assertEqual(routes[0]["spec"]["parentRefs"][0]["name"], "swirl-gateway")

    def test_rejects_mutable_latest_privileged_port_and_plaintext_secrets(self):
        mod = load_compiler()
        base = {
            "schemaVersion": 1,
            "name": "bad-app",
            "image": "registry.example.internal/app:1.0.0",
            "port": 8080,
            "healthPath": "/healthz",
        }
        with self.assertRaises(mod.AppContractError):
            mod.validate_contract({**base, "image": "registry.example.internal/app:latest"})
        with self.assertRaises(mod.AppContractError):
            mod.validate_contract({**base, "port": 80})
        with self.assertRaises(mod.AppContractError):
            mod.validate_contract({**base, "env": {"DB_PASSWORD": "leaked"}})
        with self.assertRaises(mod.AppContractError):
            mod.validate_contract({**base, "data": ["oracle"]})


if __name__ == "__main__":
    unittest.main()
