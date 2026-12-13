#!/usr/bin/env python3
"""Tests for declarative Odoo Community business profiles (TODO §40)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from odoo_profiles import (  # noqa: E402
    FORBIDDEN_ENTERPRISE_MODULES,
    ODOO_BUSINESS_PROFILES,
    resolve_odoo_profiles,
)


class OdooProfilesTests(unittest.TestCase):
    def test_invoicing_accounting_pulls_crm_and_french_pdp_community_modules(self) -> None:
        plan = resolve_odoo_profiles(["invoicing-accounting"])
        self.assertEqual(plan["profiles"], ["crm-sales", "invoicing-accounting"])
        self.assertIn("l10n_fr_account", plan["modules"])
        self.assertIn("l10n_fr_pdp", plan["modules"])
        self.assertIn("l10n_fr_facturx_chorus_pro", plan["modules"])
        self.assertEqual(plan["countryCode"], "FR")
        self.assertEqual(plan["currency"], "EUR")
        self.assertFalse(set(plan["modules"]) & FORBIDDEN_ENTERPRISE_MODULES)

    def test_all_four_profiles_resolve_cleanly_with_zero_enterprise_deps(self) -> None:
        plan = resolve_odoo_profiles(list(ODOO_BUSINESS_PROFILES))
        self.assertEqual(set(plan["profiles"]), {"crm-sales", "invoicing-accounting", "projects-timesheets", "hr"})
        self.assertFalse(set(plan["modules"]) & FORBIDDEN_ENTERPRISE_MODULES)
        self.assertIn("--without-demo=all", plan["bootstrapCommand"])

    def test_refuses_enterprise_only_extra_module(self) -> None:
        with self.assertRaises(ValueError):
            resolve_odoo_profiles(["hr"], extra_modules=["web_enterprise"])

    def test_refuses_unknown_profile(self) -> None:
        with self.assertRaises(ValueError):
            resolve_odoo_profiles(["nonexistent-profile"])


if __name__ == "__main__":
    unittest.main()
