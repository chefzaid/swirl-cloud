#!/usr/bin/env python3
"""Tests for scripts/generate-dora-register.py (ESA DORA Register of Information, TODO §60)."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/generate-dora-register.py"


def load_mod():
    spec = importlib.util.spec_from_file_location("generate_dora_register", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class DoraRegisterTests(unittest.TestCase):
    def test_generates_and_validates_all_five_dora_tables_from_external_services(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "dora"
            proc = subprocess.run(
                [
                    sys.executable, str(SCRIPT),
                    "--output", str(out),
                    "--contract-ref", "CTR-2026-0042",
                    "--entity-lei", "969500EXAMPLEBANK001",
                    "--provider-name", "Example Sovereign Cloud SAS",
                    "--provider-id", "FRRCS123456789",
                    "--provider-country", "FR",
                    "--data-country", "FR",
                    "--annual-expense-eur", "48000",
                    "--start-date", "2026-01-01",
                    "--end-date", "2028-12-31",
                    "--last-exit-test-date", "2026-11-15",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            summary = json.loads(proc.stdout)
            self.assertTrue(summary["validation"]["valid"])
            self.assertEqual(summary["validation"]["tables_checked"], 5)
            self.assertGreater(summary["subcontractors_exported"], 0)
            self.assertEqual(summary["tables"]["B_02.02.csv"], 4)
            self.assertEqual(summary["tables"]["B_07.01.csv"], 4)

            # Corrupt foreign key in B_07.01.csv -> validator must catch it.
            b07 = out / "B_07.01.csv"
            text = b07.read_text(encoding="utf-8").replace("CTR-2026-0042", "CTR-ORPHAN-999")
            b07.write_text(text, encoding="utf-8")
            mod = load_mod()
            bad = mod.validate_dora_register(out)
            self.assertFalse(bad["valid"])
            self.assertTrue(any("unknown contract_reference_number" in e for e in bad["errors"]))

    def test_rejects_invalid_dates_and_country_codes(self):
        mod = load_mod()
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(mod.DoraRegisterError):
                mod.generate_dora_register(
                    tmp,
                    contract_ref="CTR-1",
                    entity_lei="969500EXAMPLEBANK001",
                    provider_name="Example Cloud",
                    provider_id="FR12345",
                    data_country="FRANCE",
                    start_date="2026-01-01",
                    end_date="2026-12-31",
                )
            with self.assertRaises(mod.DoraRegisterError):
                mod.generate_dora_register(
                    tmp,
                    contract_ref="CTR-1",
                    entity_lei="969500EXAMPLEBANK001",
                    provider_name="Example Cloud",
                    provider_id="FR12345",
                    start_date="2027-01-01",
                    end_date="2026-12-31",
                )

            # Verify CSV formula neutralization including leading whitespace & newline
            self.assertEqual(mod._spreadsheet_safe("=CMD()"), "'=CMD()")
            self.assertEqual(mod._spreadsheet_safe(" =CMD()"), "' =CMD()")
            self.assertEqual(mod._spreadsheet_safe("\n=CMD()"), "'\n=CMD()")
            self.assertEqual(mod._spreadsheet_safe("FR"), "FR")

            # NaN/negative/bool annual_expense_eur and notice_period_days refused
            for bad_kw in (
                {"annual_expense_eur": float("nan")},
                {"annual_expense_eur": -100.0},
                {"annual_expense_eur": True},
                {"notice_period_days": -1},
                {"notice_period_days": False},
            ):
                with self.assertRaises(mod.DoraRegisterError, msg=f"Should reject {bad_kw}"):
                    mod.generate_dora_register(
                        tmp,
                        contract_ref="CTR-1",
                        entity_lei="969500EXAMPLEBANK001",
                        provider_name="Example Cloud",
                        provider_id="FR12345",
                        start_date="2026-01-01",
                        end_date="2026-12-31",
                        **bad_kw,
                    )


if __name__ == "__main__":
    unittest.main()
