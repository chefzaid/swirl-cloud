#!/usr/bin/env python3
"""Tests for GDPR Art. 28 DPA, DORA Art. 30 Addendum, and CRA ADR 0068 completeness (TODO §43)."""

from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class LegalTemplatesTests(unittest.TestCase):
    def test_dpa_template_covers_gdpr_art28_and_art30_2_clauses(self):
        text = (ROOT / "docs/legal/dpa-template.md").read_text(encoding="utf-8")
        for required in (
            "2021/915",
            "Art. 28(3)(a)",
            "Art. 28(3)(b)",
            "Art. 28(3)(c)",
            "Art. 28(2)",
            "Art. 28(3)(e)",
            "Art. 28(3)(g)",
            "Art. 28(3)(h)",
            "Art. 30(2)",
            "--contract-annex",
            "[TO COMPLETE",
        ):
            self.assertIn(required, text, f"DPA template missing {required!r}")

    def test_dora_addendum_covers_every_art30_2_and_art30_3_clause(self):
        text = (ROOT / "docs/legal/dora-addendum-template.md").read_text(encoding="utf-8")
        for letter in "abcdefghi":
            self.assertIn(f"Art. 30(2)({letter})", text, f"DORA addendum missing Art. 30(2)({letter})")
        for letter in "abcdef":
            self.assertIn(f"Art. 30(3)({letter})", text, f"DORA addendum missing Art. 30(3)({letter})")
        self.assertIn("TIBER-EU", text)
        self.assertIn("--contract-annex", text)

    def test_cra_adr_0068_addresses_manufacturer_role_art14_and_art7_classification(self):
        text = (ROOT / "docs/adr/0068-cyber-resilience-act-classification.md").read_text(encoding="utf-8")
        for required in ("2024/2847", "Art. 14", "Art. 69(3)", "Art. 7(1)", "Default class", "0065-fleet-architecture-outbound-only.md"):
            self.assertIn(required, text, f"CRA ADR 0068 missing {required!r}")


if __name__ == "__main__":
    unittest.main()
