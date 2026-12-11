#!/usr/bin/env python3
"""Tests for config/addon-catalogue.yaml and scripts/lib/addon_contract.py (TODO §56, §32)."""

import copy
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import addon_contract as ac  # noqa: E402


class AddonContractTests(unittest.TestCase):
    def test_shipped_addon_catalogue_validates_and_covers_core_services(self):
        addons = ac.load_and_validate_addons()
        by_name = {a["name"]: a for a in addons}
        for required in ("postgres", "redis", "valkey", "kafka", "clickhouse", "bucket", "grist"):
            self.assertIn(required, by_name)

        # Redis is internal-only per 2026-11-28 licence decision; Valkey is hosted multi-tenant.
        self.assertFalse(by_name["redis"]["hostedMultiTenant"])
        self.assertTrue(by_name["valkey"]["hostedMultiTenant"])
        self.assertTrue(by_name["postgres"]["hostedMultiTenant"])
        self.assertTrue(by_name["clickhouse"]["hostedMultiTenant"])

    def test_refuses_sspl_and_source_available_for_hosted_multi_tenant(self):
        addons = ac.load_and_validate_addons()
        sample = copy.deepcopy(addons[0])
        for bad_lic in ("SSPL-1.0", "Elastic-2.0", "BUSL-1.1", "LicenseRef-RSALv2"):
            broken = copy.deepcopy(sample)
            broken["name"] = "forbidden-db"
            broken["licence"] = bad_lic
            broken["hostedMultiTenant"] = True
            with self.assertRaises(ac.AddonContractError):
                ac.validate_addon_entry(broken)

    def test_refuses_missing_contract_sections_and_unknown_sizes(self):
        addons = ac.load_and_validate_addons()
        pg = copy.deepcopy(next(a for a in addons if a["name"] == "postgres"))

        missing_exit = copy.deepcopy(pg)
        missing_exit["exitExport"] = {}
        with self.assertRaises(ac.AddonContractError):
            ac.validate_addon_entry(missing_exit)

        bad_size = copy.deepcopy(pg)
        bad_size["sizes"] = ["pg-nonexistent-99"]
        with self.assertRaises(ac.AddonContractError):
            ac.validate_addon_entry(bad_size)


if __name__ == "__main__":
    unittest.main()
