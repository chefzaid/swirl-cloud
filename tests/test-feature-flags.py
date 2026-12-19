#!/usr/bin/env python3
"""Tests for Claimable Feature Flags (Unleash) compiler and change-record audit helper (TODO §35 / ADR 0062)."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import feature_flags as ff  # noqa: E402


class FeatureFlagsTests(unittest.TestCase):
    def test_compiles_custom_and_default_environments_with_vault_external_secrets(self):
        claim = ff.compile_feature_flag_claim(
            app_name="checkout",
            environments=["dev", "qa", "staging", "prod"],
        )
        self.assertEqual(claim["provider"], "unleash")
        self.assertEqual(claim["licence"], "Apache-2.0")
        self.assertEqual([e["environment"] for e in claim["environments"]], ["dev", "qa", "staging", "prod"])
        self.assertEqual(claim["environments"][3]["vaultPath"], "apps/checkout/prod/feature-flags")
        self.assertEqual(len(claim["externalSecrets"]), 4)
        prod_es = claim["externalSecrets"][3]
        self.assertEqual(prod_es["metadata"]["namespace"], "apps-checkout-prod")
        self.assertEqual(prod_es["spec"]["secretStoreRef"]["name"], "vault-backend-prod")
        self.assertEqual(prod_es["spec"]["dataFrom"][0]["extract"]["key"], "apps/checkout/prod/feature-flags")

    def test_flag_toggle_change_record_requires_reason_in_production(self):
        rec = ff.record_flag_change(
            actor="alice@example.internal",
            project="checkout",
            environment="prod",
            flag_name="new-sepa-instant-flow",
            before_enabled=False,
            after_enabled=True,
            rollout_percent=25,
            reason="Gradual 25% SEPA Instant rollout after staging verification",
        )
        self.assertEqual(rec["action"], "feature_flag.toggle")
        self.assertEqual(rec["after"], {"enabled": True, "rollout_percent": 25})

        with self.assertRaises(ff.FeatureFlagError):
            ff.record_flag_change(
                actor="alice@example.internal",
                project="checkout",
                environment="prod",
                flag_name="new-sepa-instant-flow",
                before_enabled=False,
                after_enabled=True,
                reason="",
            )
        with self.assertRaises(ff.FeatureFlagError):
            ff.record_flag_change(
                actor="alice@example.internal",
                project="checkout",
                environment="int",
                flag_name="BAD FLAG!",
                before_enabled=False,
                after_enabled=True,
            )

    def test_hardening_rejects_case_variant_prod_without_reason_bool_rollout_duplicate_envs_and_bad_url(self):
        with self.assertRaises(ff.FeatureFlagError):
            ff.record_flag_change(
                actor="alice@example.internal",
                project="checkout",
                environment=" PROD ",
                flag_name="sepa-flow",
                before_enabled=False,
                after_enabled=True,
                reason="",
            )
        with self.assertRaises(ff.FeatureFlagError):
            ff.record_flag_change(
                actor="alice@example.internal",
                project="checkout",
                environment="int",
                flag_name="sepa-flow",
                before_enabled=False,
                after_enabled=True,
                rollout_percent=True,
            )
        with self.assertRaises(ff.FeatureFlagError):
            ff.compile_feature_flag_claim(app_name="checkout", environments=["prod", "PROD"])
        with self.assertRaises(ff.FeatureFlagError):
            ff.compile_feature_flag_claim(app_name="checkout", unleash_url="javascript:alert(1)")


if __name__ == "__main__":
    unittest.main()
