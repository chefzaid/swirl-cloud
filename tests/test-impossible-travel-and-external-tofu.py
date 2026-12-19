#!/usr/bin/env python3
"""Tests for impossible-travel login detection & project external OpenTofu (TODO §37, §52)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from impossible_travel import detect_impossible_travel, haversine_km  # noqa: E402
from project_external_tofu import compile_project_external_tofu  # noqa: E402


class ImpossibleTravelAndExternalTofuTests(unittest.TestCase):
    def test_detects_paris_to_tokyo_in_30_minutes_and_ignores_normal_or_vpn(self) -> None:
        self.assertGreater(haversine_km(48.8566, 2.3522, 35.6762, 139.6503), 9500)

        events = [
            # Impossible travel: Paris -> Tokyo in 30 minutes
            {"user": "alice", "ip": "198.51.100.1", "city": "Paris", "lat": 48.8566, "lon": 2.3522, "timestamp": 1700000000},
            {"user": "alice", "ip": "203.0.113.9", "city": "Tokyo", "lat": 35.6762, "lon": 139.6503, "timestamp": 1700001800},
            # Plausible flight: Paris -> Lyon in 2 hours (~392 km -> 196 km/h)
            {"user": "bob", "ip": "198.51.100.2", "city": "Paris", "lat": 48.8566, "lon": 2.3522, "timestamp": 1700000000},
            {"user": "bob", "ip": "198.51.100.3", "city": "Lyon", "lat": 45.7640, "lon": 4.8357, "timestamp": 1700007200},
            # Corporate VPN hop ignored
            {"user": "carol", "ip": "198.51.100.5", "city": "Paris", "lat": 48.8566, "lon": 2.3522, "timestamp": 1700000000},
            {"user": "carol", "ip": "192.0.2.50", "city": "Frankfurt", "lat": 50.1109, "lon": 8.6821, "timestamp": 1700000060},
        ]
        findings = detect_impossible_travel(events, vpn_egress_ips={"192.0.2.50"})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["user"], "alice")
        self.assertEqual(findings[0]["alert"], "ImpossibleTravelDetected")
        self.assertGreater(findings[0]["impliedSpeedKmh"], 15000)

        # Invalid WGS-84 coordinates and NaN/bool threshold parameters refused
        with self.assertRaises(ValueError):
            haversine_km(95.0, 0.0, 0.0, 0.0)
        with self.assertRaises(ValueError):
            detect_impossible_travel(events, max_plausible_kmh=float("nan"))
        with self.assertRaises(ValueError):
            detect_impossible_travel(events, min_distance_km=True)
        # Corrupted NaN/out-of-range login coordinates are skipped without dropping real findings
        corrupted = [{"user": "alice", "ip": "198.51.100.9", "lat": float("nan"), "lon": 0.0, "timestamp": 1700000900}]
        self.assertEqual(len(detect_impossible_travel(events + corrupted, vpn_egress_ips={"192.0.2.50"})), 1)

    def test_external_tofu_enforces_eu_provider_and_vault_scope(self) -> None:
        plan = compile_project_external_tofu(
            app_name="shop",
            environment="uat",
            provider="ovhcloud",
            region="GRA",
            resources=[{"kind": "provider_bucket", "name": "shop-assets"}],
            gitlab_project_api_url="https://gitlab.example.eu/api/v4/projects/42",
        )
        self.assertEqual(plan["vaultOutputPath"], "apps/shop/uat/external")
        self.assertTrue(plan["stateBackend"]["encryptedAtRest"])
        self.assertIn("tofu-plan-uat", plan["ciJobs"])
        self.assertIn("tofu-apply-uat", plan["ciJobs"])

        for bad_vault_path in (
            "infra/postgres",
            "apps/shop/uat/../../infra/vault-root",
            'apps/shop/uat/external"; id #',
            "apps/shop/uat/$(whoami)",
        ):
            with self.assertRaises(PermissionError, msg=f"Should reject vault_output_path={bad_vault_path!r}"):
                compile_project_external_tofu(
                    app_name="shop",
                    environment="uat",
                    provider="ovhcloud",
                    region="GRA",
                    resources=[{"kind": "dns_zone", "name": "shop.eu"}],
                    gitlab_project_api_url="https://gitlab.example.eu/api/v4/projects/42",
                    vault_output_path=bad_vault_path,
                )

        with self.assertRaises(ValueError):
            compile_project_external_tofu(
                app_name="shop",
                environment="uat",
                provider="ovhcloud",
                region="GRA",
                resources=[{"kind": "dns_zone", "name": "shop.eu"}],
                gitlab_project_api_url="http://user:pass@gitlab.example.eu/api/v4/projects/42",
            )

        with self.assertRaises(ValueError):
            compile_project_external_tofu(
                app_name="shop",
                environment="uat",
                provider="aws",
                region="us-east-1",
                resources=[{"kind": "provider_bucket", "name": "shop-assets"}],
                gitlab_project_api_url="https://gitlab.example.eu/api/v4/projects/42",
            )


if __name__ == "__main__":
    unittest.main()
