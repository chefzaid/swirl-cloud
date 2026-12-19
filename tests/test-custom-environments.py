#!/usr/bin/env python3
"""Tests for installation-chosen custom deployment environment topologies."""

from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import custom_environments as ce  # noqa: E402
COMPILER = ROOT / "scripts/compile-app-contract.py"


class CustomEnvironmentsTest(unittest.TestCase):
    def test_default_topology_preserves_int_uat_prod_and_custom_four_stage_enforces_order(self):
        default_topo = ce.validate_environment_topology()
        self.assertEqual([e["name"] for e in default_topo], ["int", "uat", "prod"])
        self.assertEqual([e["namespace"] for e in default_topo], ["apps-int", "apps-uat", "apps"])
        self.assertEqual(default_topo[2]["behavior"]["trace_sample_rate"], 0.1)
        self.assertTrue(default_topo[0]["behavior"]["mail_catcher_enabled"])

        custom = ce.validate_environment_topology(
            [
                {"name": "dev", "kind": "development"},
                {"name": "qa", "kind": "testing"},
                {"name": "staging", "kind": "staging"},
                {"name": "eu-live", "kind": "production"},
            ]
        )
        self.assertEqual([e["namespace"] for e in custom], ["apps-dev", "apps-qa", "apps-staging", "apps-eu-live"])
        self.assertTrue(custom[3]["behavior"]["protected_release_runner"])
        self.assertFalse(custom[3]["behavior"]["mail_catcher_enabled"])

        # Skipping qa/staging to jump straight to eu-live is refused
        with self.assertRaises(ce.CustomEnvironmentError):
            ce.validate_promotion_step(custom, target_env="eu-live", completed_envs={"dev"})

        # Completing dev -> qa -> staging allows promotion to eu-live
        ok = ce.validate_promotion_step(custom, target_env="eu-live", completed_envs={"dev", "qa", "staging"})
        self.assertTrue(ok["allowed"])

        # Internal tool scoped only to eu-live can promote directly
        prod_only = ce.validate_promotion_step(
            custom, target_env="eu-live", completed_envs=set(), app_environments=["eu-live"]
        )
        self.assertTrue(prod_only["allowed"])

    def test_rejects_missing_production_or_non_prod_after_prod(self):
        with self.assertRaises(ce.CustomEnvironmentError):
            ce.validate_environment_topology([{"name": "dev", "kind": "development"}])

        with self.assertRaises(ce.CustomEnvironmentError):
            ce.validate_environment_topology(
                [
                    {"name": "prod", "kind": "production"},
                    {"name": "qa", "kind": "testing"},
                ]
            )
        for reserved_ns in ("infra", "kube-system", "longhorn-system", "argocd"):
            with self.assertRaises(ce.CustomEnvironmentError):
                ce.validate_environment_topology([{"name": "prod", "kind": "production", "namespace": reserved_ns}])
        # Two environments cannot share the same namespace (breaks prod/non-prod isolation)
        with self.assertRaises(ce.CustomEnvironmentError):
            ce.validate_environment_topology(
                [
                    {"name": "uat", "kind": "staging", "namespace": "apps"},
                    {"name": "prod", "kind": "production", "namespace": "apps"},
                ]
            )

    def test_app_contract_compiler_supports_custom_dev_qa_staging_eu_live_topology(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            topo_file = tmp_path / "environments.yaml"
            topo_file.write_text(
                yaml.safe_dump({
                    "environments": [
                        {"name": "dev", "kind": "development"},
                        {"name": "qa", "kind": "testing"},
                        {"name": "staging", "kind": "staging"},
                        {"name": "eu-live", "kind": "production"},
                    ]
                }),
                encoding="utf-8",
            )
            contract = tmp_path / "swirl-app.yaml"
            contract.write_text(
                "schemaVersion: 1\nname: ledger\n"
                "image: registry.example.internal/team/ledger:2.0.0\n"
                "port: 8080\nenvironments: [eu-live, dev, staging, qa]\n"
                "replicas:\n  dev: 1\n  qa: 1\n  staging: 2\n  eu-live: 3\n",
                encoding="utf-8",
            )
            out = tmp_path / "out"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(COMPILER),
                    str(contract),
                    "--output",
                    str(out),
                    "--domain",
                    "apps.corp.example",
                    "--environments-file",
                    str(topo_file),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            summary = json.loads(proc.stdout)
            # Installation promotion order preserved even when contract listed envs out of order
            self.assertEqual(summary["environments"], ["dev", "qa", "staging", "eu-live"])

            promo = json.loads((out / "infra/promotion-order.json").read_text(encoding="utf-8"))
            self.assertEqual([s["name"] for s in promo["stages"]], ["dev", "qa", "staging", "eu-live"])
            self.assertEqual(promo["stages"][3]["requires"], ["dev", "qa", "staging"])
            self.assertTrue(promo["stages"][0]["automatedSync"])
            self.assertTrue(promo["stages"][1]["automatedSync"])
            self.assertFalse(promo["stages"][2]["automatedSync"])
            self.assertFalse(promo["stages"][3]["automatedSync"])
            self.assertTrue(promo["stages"][3]["protectedReleaseRunner"])
            self.assertFalse(promo["stages"][3]["mailCatcherEnabled"])

            # Primary production env gets bare hostname, production priority class, critical alert, prod quota
            live_docs = list(yaml.safe_load_all((out / "environments/eu-live/manifests.yaml").read_text(encoding="utf-8")))
            by_kind = {d["kind"]: d for d in live_docs}
            self.assertEqual(by_kind["Deployment"]["spec"]["template"]["spec"]["priorityClassName"], "production")
            self.assertEqual(by_kind["Ingress"]["spec"]["rules"][0]["host"], "ledger.apps.corp.example")
            alerts = {r["alert"]: r for r in by_kind["PrometheusRule"]["spec"]["groups"][0]["rules"]}
            self.assertEqual(alerts["AppDeploymentReplicasUnavailable"]["labels"]["severity"], "critical")

            live_quota = list(yaml.safe_load_all((out / "platform/namespaces/ledger-eu-live.yaml").read_text(encoding="utf-8")))[1]
            self.assertEqual(live_quota["spec"]["hard"]["requests.cpu"], "8")

            # Argo CD AppProject allows developer sync on dev/qa/staging, denies sync on eu-live (production)
            proj = yaml.safe_load((out / "argocd/project-ledger.yaml").read_text(encoding="utf-8"))
            dev_role = [r for r in proj["spec"]["roles"] if r["name"] == "developer"][0]
            self.assertTrue(any("ledger-qa" in p and "sync" in p for p in dev_role["policies"]))
            self.assertFalse(any("ledger-eu-live" in p and "sync" in p for p in dev_role["policies"]))

            # Unknown env not in installation topology is rejected
            bad_contract = tmp_path / "bad.yaml"
            bad_contract.write_text(
                "schemaVersion: 1\nname: ledger\nimage: reg/app:1.0.0\nport: 8080\nenvironments: [int, eu-live]\n",
                encoding="utf-8",
            )
            bad = subprocess.run(
                [sys.executable, str(COMPILER), str(bad_contract), "--output", str(tmp_path / "bad-out"), "--environments-file", str(topo_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad.returncode, 0)
            # Bare-string completed_envs must not bypass promotion gate
            topo = ce.validate_environment_topology([
                {"name": "a", "kind": "development"},
                {"name": "prod", "kind": "production"},
            ])
            with self.assertRaises(ce.CustomEnvironmentError):
                ce.validate_promotion_step(topo, target_env="prod", completed_envs="staging")  # type: ignore[arg-type]
            self.assertIn("not declared in installation topology", bad.stderr)


if __name__ == "__main__":
    unittest.main()
