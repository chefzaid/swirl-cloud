#!/usr/bin/env python3
"""Tests for installation-chosen custom deployment environment topologies."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import custom_environments as ce  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
