#!/usr/bin/env python3
"""Tests for Ed25519 offline commercial licence verifier with non-disruption guarantee."""

from pathlib import Path
import sys
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import offline_licence as ol  # noqa: E402


class OfflineLicenceTest(unittest.TestCase):
    def test_valid_expired_and_tampered_licences_never_disrupt_running_workloads(self):
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()

        env = ol.sign_offline_licence(
            private_key=priv,
            licence_id="LIC-2026-001",
            customer="Acme Sovereign EU",
            tier="partner",
            features=["partner_whitelabel", "fleet_console"],
            issued_on="2026-01-01",
            expires_on="2026-12-31",
            max_nodes=25,
        )

        # Active during term
        active = ol.evaluate_offline_licence(env, public_key=pub, as_of="2026-06-15")
        self.assertEqual(active["status"], "active")
        self.assertEqual(active["enabled_commercial_features"], ["fleet_console", "partner_whitelabel"])
        self.assertTrue(active["core_platform_enabled"])
        self.assertFalse(active["running_workloads_affected"])

        # Expired disables ONLY commercial features; core & running workloads untouched
        expired = ol.evaluate_offline_licence(env, public_key=pub, as_of="2027-01-05")
        self.assertEqual(expired["status"], "expired")
        self.assertEqual(expired["enabled_commercial_features"], [])
        self.assertTrue(expired["core_platform_enabled"])
        self.assertFalse(expired["running_workloads_affected"])

        # Tampered payload fails signature verification cleanly without disrupting workloads
        tampered = {"payload": {**env["payload"], "maxNodes": 999}, "signature": env["signature"]}
        bad = ol.evaluate_offline_licence(tampered, public_key=pub, as_of="2026-06-15")
        self.assertEqual(bad["status"], "invalid_signature")
        self.assertEqual(bad["enabled_commercial_features"], [])
        self.assertFalse(bad["running_workloads_affected"])

        # Future issuedOn (not yet valid) fails safely into community core fallback
        early = ol.evaluate_offline_licence(env, public_key=pub, as_of="2025-12-15")
        self.assertEqual(early["status"], "not_yet_valid")
        self.assertEqual(early["enabled_commercial_features"], [])
        self.assertTrue(early["core_platform_enabled"])
        self.assertFalse(early["running_workloads_affected"])

        # Unknown algorithm fails safely without exception
        bad_alg = {**env, "algorithm": "none"}
        res_alg = ol.evaluate_offline_licence(bad_alg, public_key=pub, as_of="2026-06-15")
        self.assertEqual(res_alg["status"], "invalid")
        self.assertFalse(res_alg["running_workloads_affected"])

        # Bool max_nodes or blank tier refused when signing
        with self.assertRaises(ol.OfflineLicenceError):
            ol.sign_offline_licence(
                private_key=priv, licence_id="LIC-2", customer="Acme", tier="partner",
                features=[], issued_on="2026-01-01", expires_on="2026-12-31", max_nodes=True,
            )
        with self.assertRaises(ol.OfflineLicenceError):
            ol.sign_offline_licence(
                private_key=priv, licence_id="LIC-3", customer="Acme", tier="  ",
                features=[], issued_on="2026-01-01", expires_on="2026-12-31", max_nodes=5,
            )
        with self.assertRaises(ol.OfflineLicenceError):
            ol.sign_offline_licence(
                private_key=priv, licence_id="LIC-4", customer="Acme", tier="partner",
                features="fleet_console",  # type: ignore[arg-type]
                issued_on="2026-01-01", expires_on="2026-12-31", max_nodes=5,
            )


if __name__ == "__main__":
    unittest.main()
