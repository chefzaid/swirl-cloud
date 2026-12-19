#!/usr/bin/env python3
"""Tests verifying the Swirl Cloud Price Promise survives a +50% server cost shock without loss (TODO §66)."""

from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import price_promise_stress as pps  # noqa: E402


class PricePromiseStressTests(unittest.TestCase):
    def test_split_promise_survives_50_and_100_pct_server_hikes_with_zero_loss(self) -> None:
        portfolio = [
            {
                "contract_id": "c-byos-01",
                "hardware_model": "byos",
                "platform_fee_eur": 299.0,
                "base_hardware_cost_eur": 0.0,
                "support_delivery_cost_eur": 80.0,
            },
            {
                "contract_id": "c-rented-02",
                "hardware_model": "rented-passthrough",
                "platform_fee_eur": 399.0,
                "base_hardware_cost_eur": 600.0,
                "support_delivery_cost_eur": 120.0,
            },
            {
                "contract_id": "c-owned-03",
                "hardware_model": "owned-or-committed",
                "platform_fee_eur": 499.0,
                "base_hardware_cost_eur": 800.0,
                "billed_hardware_eur": 900.0,
                "support_delivery_cost_eur": 150.0,
            },
        ]

        sim50 = pps.simulate_server_cost_shock(portfolio, rented_server_increase_pct=50.0)
        self.assertTrue(sim50["survives_shock_without_loss"])
        self.assertEqual(sim50["underwater_contracts"], [])

        by_id = {c["contract_id"]: c for c in sim50["contracts"]}
        # BYOS customer completely untouched
        self.assertEqual(by_id["c-byos-01"]["customer_total_eur"], 299.0)
        self.assertEqual(by_id["c-byos-01"]["passthrough_delta_shown_eur"], 0.0)
        # Rented pass-through keeps platform fee fixed at 399 EUR and transparently shows +300 EUR provider pass-through
        self.assertEqual(by_id["c-rented-02"]["fixed_platform_fee_eur"], 399.0)
        self.assertEqual(by_id["c-rented-02"]["passthrough_delta_shown_eur"], 300.0)
        self.assertEqual(by_id["c-rented-02"]["gross_margin_eur"], 279.0)
        # Owned/committed hardware unaffected by spot hikes
        self.assertEqual(by_id["c-owned-03"]["customer_total_eur"], 1399.0)

        # Even +100% hardware shock leaves zero loss
        sim100 = pps.simulate_server_cost_shock(portfolio, rented_server_increase_pct=100.0)
        self.assertTrue(sim100["survives_shock_without_loss"])

    def test_legacy_fixed_all_in_rented_antipattern_caught_underwater(self) -> None:
        risky = [
            {
                "contract_id": "c-legacy-risky",
                "hardware_model": "fixed-all-in-rented",
                "platform_fee_eur": 250.0,
                "base_hardware_cost_eur": 900.0,
                "billed_hardware_eur": 900.0,
                "support_delivery_cost_eur": 80.0,
            }
        ]
        sim = pps.simulate_server_cost_shock(risky, rented_server_increase_pct=50.0)
        self.assertFalse(sim["survives_shock_without_loss"])
        self.assertEqual(sim["underwater_contracts"], ["c-legacy-risky"])
        self.assertLess(sim["contracts"][0]["gross_margin_eur"], 0.0)

        # NaN/inf/bool shock or fee values must be rejected (never silently passing as profitable)
        for bad_pct in (float("nan"), float("inf"), True):
            with self.assertRaises(pps.PricingStressError):
                pps.simulate_server_cost_shock(risky, rented_server_increase_pct=bad_pct)  # type: ignore[arg-type]
        with self.assertRaises(pps.PricingStressError):
            pps.simulate_server_cost_shock(
                [{"contract_id": "c-nan", "hardware_model": "byos", "platform_fee_eur": float("nan")}],
                rented_server_increase_pct=10.0,
            )


if __name__ == "__main__":
    unittest.main()
