#!/usr/bin/env python3
"""Tests for EU Data Act Art. 25-30 switching terms validator & exit manifest generator (TODO §43)."""

from __future__ import annotations

from datetime import date
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import data_act_exit as da  # noqa: E402


class DataActExitTests(unittest.TestCase):
    def test_compliant_zero_fee_switching_manifest(self) -> None:
        m = da.validate_and_render_switching_schedule(
            org_id="acme-eu",
            notice_days=30,
            transition_days=30,
            post_exit_retrieval_days=30,
            switching_fee_eur=0.0,
            egress_fee_eur=0.0,
            effective_date=date(2027, 2, 1),
        )
        self.assertTrue(m["zeroSwitchingChargesGuaranteed"])
        self.assertEqual(len(m["exportableDataInventory"]), 7)
        self.assertIn("GDPR Art. 48", m["article28JurisdictionStatement"]["thirdCountryAccessSafeguards"])
        self.assertEqual(len(m["manifestSha256"]), 64)

    def test_data_act_violations_refused(self) -> None:
        # Notice > 60d refused
        with self.assertRaises(da.DataActViolationError):
            da.validate_and_render_switching_schedule(org_id="a", notice_days=90, effective_date=date(2027, 2, 1))
        # Post-exit retrieval < 30d refused
        with self.assertRaises(da.DataActViolationError):
            da.validate_and_render_switching_schedule(org_id="a", post_exit_retrieval_days=14, effective_date=date(2027, 2, 1))
        # Switching/egress fees banned from 2027-01-12
        with self.assertRaisesRegex(da.DataActViolationError, "2027-01-12"):
            da.validate_and_render_switching_schedule(org_id="a", egress_fee_eur=50.0, effective_date=date(2027, 1, 12))
        # Transition > 30d without technical reason refused
        with self.assertRaises(da.DataActViolationError):
            da.validate_and_render_switching_schedule(org_id="a", transition_days=90, effective_date=date(2027, 2, 1))


if __name__ == "__main__":
    unittest.main()
