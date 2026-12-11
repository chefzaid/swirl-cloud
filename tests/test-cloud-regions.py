#!/usr/bin/env python3
"""Tests for sovereign EU multi-region data-residency locks and compliant failover routing."""

from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_regions as cr  # noqa: E402


class CloudRegionsTests(unittest.TestCase):
    def test_french_secnumcloud_residency_and_failover(self) -> None:
        reg = cr.validate_region_for_org("eu-west-3", allowed_countries={"FR"}, require_secnumcloud=True)
        self.assertEqual(reg["country"], "FR")
        self.assertTrue(reg["secnumcloud_qualified"])

        # Failover stays strictly in France AND on SecNumCloud-qualified partner zone
        peer = cr.resolve_failover_region("eu-west-3", allowed_countries={"FR"}, require_secnumcloud=True)
        self.assertEqual(peer, "eu-west-4")

        # Non-SecNumCloud Paris region refused for SecNumCloud org
        with self.assertRaisesRegex(cr.ResidencyViolationError, "SecNumCloud"):
            cr.validate_region_for_org("eu-west-1", allowed_countries={"FR"}, require_secnumcloud=True)

        # Frankfurt refused for France-locked HDS org
        with self.assertRaisesRegex(cr.ResidencyViolationError, "Data residency lock"):
            cr.validate_region_for_org("eu-central-1", allowed_countries={"FR"})

    def test_german_bsi_c5_residency_failover_stays_in_germany(self) -> None:
        peer = cr.resolve_failover_region("eu-central-1", allowed_countries={"DE"})
        self.assertEqual(peer, "eu-central-2")
        self.assertEqual(cr.EU_REGIONS[peer]["country"], "DE")

        # Unknown / non-EU region refused
        with self.assertRaises(cr.ResidencyViolationError):
            cr.validate_region_for_org("us-east-1")


if __name__ == "__main__":
    unittest.main()
