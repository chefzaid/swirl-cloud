#!/usr/bin/env python3
"""Tests for cyber-insurance and SIG Lite evidence-driven questionnaire filler (TODO §61)."""

import csv
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/fill-questionnaire.py"


def load_mod():
    spec = importlib.util.spec_from_file_location("fill_questionnaire", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class QuestionnaireFillerTests(unittest.TestCase):
    def test_fills_french_cyber_insurance_and_sig_lite_with_dates_and_improvements(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev_path = Path(tmp) / "evidence.json"
            # Simulate realistic live posture: most controls passing/attested, admin-mfa failing/manual.
            catalog = yaml.safe_load((ROOT / "k8s/files/compliance-controls.yaml").read_text(encoding="utf-8"))
            evidence = {
                c["id"]: {"status": "passing" if c.get("checks") else "attested", "date": "2026-12-10"}
                for c in catalog["controls"]
            }
            evidence["admin-mfa"] = {"status": "no_evidence", "date": "2026-12-10"}
            ev_path.write_text(json.dumps(evidence), encoding="utf-8")

            for form_name in ("cyber-insurance-fr", "sig-lite"):
                proc = subprocess.run(
                    [sys.executable, str(SCRIPT), form_name, "--evidence-json", str(ev_path), "--format", "json"],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                filled = json.loads(proc.stdout)
                self.assertEqual(filled["formId"], form_name)
                self.assertEqual(filled["totalQuestions"], 8)
                self.assertEqual(filled["answeredYes"], 7)
                # The single question depending on admin-mfa must surface in improvements!
                self.assertEqual(len(filled["improvements"]), 1)
                self.assertIn("admin-mfa", filled["improvements"][0]["blocking_controls"])
                for ans in filled["answers"]:
                    self.assertEqual(ans["evidence_date"], "2026-12-10")

                # CSV export parses cleanly
                csv_proc = subprocess.run(
                    [sys.executable, str(SCRIPT), form_name, "--evidence-json", str(ev_path), "--format", "csv"],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(csv_proc.returncode, 0, csv_proc.stderr)
                rows = list(csv.DictReader(io.StringIO(csv_proc.stdout)))
                self.assertEqual(len(rows), 8)

    def test_rejects_unknown_control_id_in_custom_form(self):
        mod = load_mod()
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad-form.yaml"
            bad.write_text(yaml.safe_dump({
                "schemaVersion": 1,
                "formId": "bad",
                "title": "Bad",
                "questions": [{
                    "id": "Q1", "domain": "Test", "question": "Does it exist?",
                    "controls": ["nonexistent-control-xyz"],
                }],
            }), encoding="utf-8")
            with self.assertRaises(mod.QuestionnaireError):
                mod.fill_questionnaire(bad)
        # Leading-space / newline CSV formula neutralization and traversal rejection
        self.assertEqual(mod._spreadsheet_safe(" =1+1"), "' =1+1")
        self.assertEqual(mod._spreadsheet_safe("\n+1"), "'\n+1")
        with self.assertRaises(mod.QuestionnaireError):
            mod.load_form("../../config/cloud-sizes")


if __name__ == "__main__":
    unittest.main()
