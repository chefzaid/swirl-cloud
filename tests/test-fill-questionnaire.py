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

    def test_collect_live_evidence_maps_prometheus_and_control_calendar(self):
        from datetime import datetime, timezone
        from types import SimpleNamespace
        mod = load_mod()
        sys.path.insert(0, str(ROOT / "scripts/lib"))
        import duties as real_duties

        class FakeProm:
            def query(self, expr):
                if "aide" in expr and "swirl_cloud_aide_entries" in expr:
                    return {"result": [{"metric": {"instance": "node-1"}, "value": [0, "1"]}]}
                if "failing" in expr or "ALERTS" in expr or "== 0" in expr or "< 70" in expr or " > " in expr or "unless on" in expr or "< swirl_cloud" in expr:
                    return {"result": []}
                return {"result": [{"metric": {}, "value": [0, "1"]}]}

        completions = {
            "restore-drill": {"done": "2026-12-20T10:00:00Z", "by": "ops", "note": ""},
            "game-day": {"done": "2026-12-25T07:59:22Z", "by": "ops", "note": ""},
        }
        fake_duties = SimpleNamespace(
            catalog=real_duties.catalog,
            recorded=lambda: completions,
            status=real_duties.status,
        )
        now = datetime(2026, 12, 25, 9, 0, tzinfo=timezone.utc)
        ev = mod.collect_live_evidence(prometheus=FakeProm(), duties_mod=fake_duties, now=now)
        self.assertEqual(ev["integrity-monitoring"]["status"], "failing")
        self.assertEqual(ev["business-continuity"], {"status": "attested", "date": "2026-12-25"})
        self.assertEqual(ev["admin-mfa"]["status"], "manual")
        filled = mod.fill_questionnaire("cyber-insurance-fr", evidence_map=ev)
        self.assertEqual(filled["totalQuestions"], 8)
        self.assertTrue(any("admin-mfa" in imp["blocking_controls"] for imp in filled["improvements"]))


if __name__ == "__main__":
    unittest.main()
