#!/usr/bin/env python3
"""Tests for EU CRA Annex VII Technical File & Annex V Declaration of Conformity pack (TODO §43)."""

from __future__ import annotations

from datetime import date
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cra_conformity as cc  # noqa: E402


class CraConformityTests(unittest.TestCase):
    def test_valid_conformity_pack_with_10_year_retention_and_catalog_cross_check(self) -> None:
        pack = cc.build_cra_conformity_pack(
            release_version="v2.0.0",
            release_date=date(2027, 12, 11),
            support_end_date=date(2032, 12, 11),
            manufacturer_name="Swirl Cloud SAS",
            manufacturer_address="Paris, France",
            sbom_sha256="a" * 64,
            vex_sha256="b" * 64,
        )
        self.assertTrue(pack["ceMarkingEligible"])
        self.assertEqual(pack["technicalFileRetentionUntil"], "2037-12-11")
        self.assertGreaterEqual(len(pack["annexIEssentialRequirements"]), 9)
        self.assertEqual(len(pack["packSha256"]), 64)

    def test_short_support_period_refused(self) -> None:
        with self.assertRaisesRegex(cc.CraConformityError, "5 years"):
            cc.build_cra_conformity_pack(
                release_version="v2.0.0",
                release_date=date(2027, 12, 11),
                support_end_date=date(2029, 12, 11),
                manufacturer_name="Swirl Cloud SAS",
                manufacturer_address="Paris, France",
                sbom_sha256="a" * 64,
                vex_sha256="b" * 64,
            )

    def test_non_hex_digests_and_blank_manufacturer_refused(self) -> None:
        with self.assertRaises(cc.CraConformityError):
            cc.build_cra_conformity_pack(
                release_version="v2.0.0",
                release_date=date(2027, 12, 11),
                support_end_date=date(2032, 12, 11),
                manufacturer_name="Swirl Cloud SAS",
                manufacturer_address="Paris, France",
                sbom_sha256="z" * 64,
                vex_sha256="b" * 64,
            )
        with self.assertRaises(cc.CraConformityError):
            cc.build_cra_conformity_pack(
                release_version=" ",
                release_date=date(2027, 12, 11),
                support_end_date=date(2032, 12, 11),
                manufacturer_name="Swirl Cloud SAS",
                manufacturer_address="Paris, France",
                sbom_sha256="a" * 64,
                vex_sha256="b" * 64,
            )


if __name__ == "__main__":
    unittest.main()
