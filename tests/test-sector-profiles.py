#!/usr/bin/env python3
"""Tests for config/sector-profiles.yaml and scripts/lib/sector_profiles.py (TODO §61)."""

import copy
from pathlib import Path
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import sector_profiles as sp  # noqa: E402


class SectorProfilesTests(unittest.TestCase):
    def test_all_five_shipped_profiles_validate_and_resolve_real_controls(self):
        profiles = sp.load_and_validate_profiles()
        for expected in (
            "accounting-law-firm",
            "software-agency-msp",
            "health-hds",
            "financial-dora-supplier",
            "small-manufacturer-edge",
        ):
            self.assertIn(expected, profiles)

        dora = sp.resolve_sector_setup("financial-dora-supplier")
        self.assertGreater(dora["mappedControlCount"], 20)
        self.assertEqual(dora["installerEnv"]["SOVEREIGNTY_MODE"], "strict")
        self.assertEqual(dora["installerEnv"]["AUDIT_RETENTION_DAYS"], "1825")
        self.assertIn("dora-register-export", dora["profile"]["duties"])

        hds = sp.resolve_sector_setup("health-hds")
        self.assertIn("hds", hds["profile"]["extraCertifications"])
        self.assertGreater(hds["mappedControlCount"], 20)

    def test_partner_can_supply_custom_sector_profile_as_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            custom = Path(tmp) / "partner-profiles.yaml"
            custom.write_text(yaml.safe_dump({
                "schemaVersion": 1,
                "profiles": [{
                    "id": "partner-legal-boutique",
                    "displayName": "Partner Legal Boutique",
                    "sovereigntyMode": "strict",
                    "odooProfile": "legal-small",
                    "modules": ["keycloak", "vault", "odoo"],
                    "complianceFrameworks": ["iso27001", "gdpr"],
                    "extraCertifications": [],
                    "addons": ["postgres", "bucket"],
                    "retention": {"auditLogDays": 365, "backupRetentionDays": 60},
                    "duties": ["restore-drill", "access-review"],
                    "sampleApps": ["case-vault"],
                }],
            }), encoding="utf-8")
            resolved = sp.resolve_sector_setup("partner-legal-boutique", path=custom)
            self.assertGreater(resolved["mappedControlCount"], 15)

    def test_rejects_unknown_addon_unknown_framework_and_short_audit_retention(self):
        base = copy.deepcopy(sp.load_and_validate_profiles()["software-agency-msp"])
        with self.assertRaises(sp.SectorProfileError):
            sp.validate_profile({**base, "addons": ["unknown-db"]}, known_addons={"postgres"})
        with self.assertRaises(sp.SectorProfileError):
            sp.validate_profile({**base, "complianceFrameworks": ["fake-fw"]}, known_frameworks={"iso27001"})
        with self.assertRaises(sp.SectorProfileError):
            sp.validate_profile({**base, "retention": {"auditLogDays": 7}})
        with self.assertRaises(sp.SectorProfileError):
            sp.validate_profile({**base, "retention": {"auditLogDays": 365, "backupRetentionDays": True}})
        with self.assertRaises(sp.SectorProfileError):
            sp.validate_profile({**base, "id": "health-hds\n"})


if __name__ == "__main__":
    unittest.main()
