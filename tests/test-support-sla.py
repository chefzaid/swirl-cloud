#!/usr/bin/env python3
"""Tests for Support SLA plan catalogue and monthly Zammad ticket response-time evaluator (TODO §66)."""

from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import support_sla as sla  # noqa: E402


class SupportSlaTests(unittest.TestCase):
    def test_catalogue_valid_and_monthly_tickets_evaluated(self) -> None:
        plans = sla.load_and_validate_support_plans()
        self.assertEqual(set(plans), {"community-self-run", "business-hours", "round-the-clock-24x7"})
        self.assertEqual(plans["round-the-clock-24x7"]["responseTimeMinutes"]["P1"], 15)

        good_month = [
            {"id": "ZAM-1", "severity": "P1", "first_response_minutes": 11.0},
            {"id": "ZAM-2", "severity": "P2", "first_response_minutes": 42.0},
            {"id": "ZAM-3", "severity": "P3", "first_response_minutes": 120.0},
            {"id": "ZAM-4", "severity": "P4", "first_response_minutes": 300.0},
        ]
        res = sla.evaluate_monthly_ticket_sla("round-the-clock-24x7", good_month)
        self.assertTrue(res["all_severities_met"])
        self.assertEqual(res["sla_compliance_pct"], 100.0)

        breach_month = good_month + [
            {"id": "ZAM-5", "severity": "P1", "first_response_minutes": 29.0},
        ]
        res2 = sla.evaluate_monthly_ticket_sla("round-the-clock-24x7", breach_month)
        self.assertFalse(res2["all_severities_met"])
        self.assertEqual(res2["breached_tickets"], 1)
        self.assertEqual(res2["breaches"][0]["ticket_id"], "ZAM-5")

        # NaN, negative, and boolean first_response_minutes rejected cleanly
        for bad_val in (float("nan"), -5.0, True):
            with self.assertRaises(sla.SupportSlaError):
                sla.evaluate_monthly_ticket_sla(
                    "round-the-clock-24x7",
                    [{"id": "ZAM-BAD", "severity": "P1", "first_response_minutes": bad_val}],
                )
        # Missing fields and symlinked plan catalogue rejected cleanly
        with self.assertRaises(sla.SupportSlaError):
            sla.evaluate_monthly_ticket_sla("round-the-clock-24x7", [{"severity": "P1"}])
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            link = pathlib.Path(tmp) / "plans.yaml"
            link.symlink_to(sla.DEFAULT_PLANS_PATH)
            with self.assertRaises(sla.SupportSlaError):
                sla.load_and_validate_support_plans(link)


if __name__ == "__main__":
    unittest.main()
