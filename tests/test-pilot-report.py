#!/usr/bin/env python3
"""Tests for FR/EN Design-Partner Pilot Scorecard generator & Ed25519 signing (TODO §44)."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/pilot-report.py"


class PilotReportTests(unittest.TestCase):
    def test_signed_french_passing_and_english_blocked_scorecards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            inp_ok = t / "pilot-ok.json"
            inp_ok.write_text(json.dumps({
                "partnerName": "Atelier Numérique SAS",
                "windowStart": "2026-09-01",
                "windowEnd": "2026-12-01",
                "milestones": {
                    "strict_verify_passed": True,
                    "first_app_in_int": True,
                    "first_app_in_prod": True,
                    "first_evidence_pack": True,
                    "first_restore_drill_passed": True,
                },
                "metrics": {
                    "availability_pct": 99.95,
                    "deploy_count": 48,
                    "last_restore_drill_age_days": 14,
                    "open_overdue_critical_cves": 0,
                    "compliance_proof_ratio": 0.96,
                },
            }), encoding="utf-8")

            key_p = t / "pilot_ed25519"
            subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_p)], check=True, capture_output=True)
            out_dir = t / "out"
            r = subprocess.run(
                [sys.executable, str(SCRIPT), "--input", str(inp_ok), "--lang", "fr",
                 "--output", str(out_dir), "--sign-key", str(key_p), "--json"],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            card = json.loads(r.stdout)
            self.assertTrue(card["readyForProduction"])
            self.assertIn("PRÊT POUR PRODUCTION", card["markdown"])
            self.assertTrue((out_dir / "pilot-scorecard.json.sig").is_file())

            # Blocked pilot (missing prod milestone & overdue CVE)
            inp_bad = t / "pilot-bad.json"
            inp_bad.write_text(json.dumps({
                "partnerName": "Beta Pilot",
                "windowStart": "2026-10-01",
                "windowEnd": "2026-12-01",
                "milestones": {"strict_verify_passed": True, "first_app_in_int": True},
                "metrics": {"availability_pct": 98.1, "deploy_count": 4, "last_restore_drill_age_days": 200,
                            "open_overdue_critical_cves": 2, "compliance_proof_ratio": 0.70},
            }), encoding="utf-8")
            r2 = subprocess.run(
                [sys.executable, str(SCRIPT), "--input", str(inp_bad), "--lang", "en", "--json"],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)
            c2 = json.loads(r2.stdout)
            self.assertFalse(c2["readyForProduction"])
            self.assertEqual(len(c2["blockers"]), 5)

    def test_rejects_nan_bool_and_string_false_milestones(self) -> None:
        import importlib.util
        spec = importlib.util.spec_from_file_location("pilot_mod", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        ok_m = {m: True for m in mod.REQUIRED_MILESTONES}
        ok_metrics = {"availability_pct": 99.9, "deploy_count": 5, "last_restore_drill_age_days": 10,
                      "open_overdue_critical_cves": 0, "compliance_proof_ratio": 0.95}
        card = mod.evaluate_pilot_scorecard(
            partner_name="P", window_start="2026-01-01", window_end="2026-02-01",
            milestones={**ok_m, "first_app_in_prod": "false"}, metrics=ok_metrics,
        )
        self.assertFalse(card["readyForProduction"])
        for bad_metrics in (
            {**ok_metrics, "availability_pct": float("nan")},
            {**ok_metrics, "compliance_proof_ratio": float("nan")},
            {**ok_metrics, "open_overdue_critical_cves": True},
        ):
            with self.assertRaises(ValueError):
                mod.evaluate_pilot_scorecard(
                    partner_name="P", window_start="2026-01-01", window_end="2026-02-01",
                    milestones=ok_m, metrics=bad_metrics,
                )

    def test_collect_live_pilot_data_evaluates_cluster_read_only(self) -> None:
        from datetime import datetime, timezone
        import importlib.util
        spec = importlib.util.spec_from_file_location("pilot_mod_live", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        def fake_kctl(*args):
            if "applications.argoproj.io" in args:
                return 0, json.dumps({"items": [
                    {"metadata": {"name": "swirl-cloud"}, "spec": {"destination": {"namespace": "infra"}},
                     "status": {"sync": {"status": "Synced"}, "health": {"status": "Healthy"}, "history": [{}, {}]}},
                    {"metadata": {"name": "demo-int"}, "spec": {"destination": {"namespace": "apps-int"}},
                     "status": {"sync": {"status": "Synced"}, "health": {"status": "Healthy"}, "history": [{}]}},
                    {"metadata": {"name": "demo-prod"}, "spec": {"destination": {"namespace": "apps"}},
                     "status": {"sync": {"status": "Synced"}, "health": {"status": "Healthy"}, "history": [{}, {}, {}]}},
                ]})
            if "swirl-cloud-duties" in args:
                return 0, json.dumps({"data": {"completions": json.dumps({"restore-drill": {"done": "2026-12-20T00:00:00Z"}})}})
            return 1, ""

        def fake_prom(expr):
            if "probe_success" in expr:
                return 0.9985
            if "passing_ratio" in expr:
                return 0.95
            if "critical-within-deadline" in expr:
                return 2.0
            return None

        with tempfile.TemporaryDirectory() as tmp:
            ev_dir = pathlib.Path(tmp)
            (ev_dir / "swirl-cloud-evidence-20261201T040000Z.tar.gz").write_bytes(b"pack")
            data = mod.collect_live_pilot_data(
                partner_name="Acme Pilot",
                kubectl_runner=fake_kctl,
                prom_query=fake_prom,
                evidence_dir=ev_dir,
                now=datetime(2026, 12, 25, 10, 0, tzinfo=timezone.utc),
            )
        card = mod.evaluate_pilot_scorecard(
            partner_name=data["partnerName"],
            window_start=data["windowStart"],
            window_end=data["windowEnd"],
            milestones=data["milestones"],
            metrics=data["metrics"],
            lang="en",
        )
        self.assertTrue(card["readyForProduction"], card["blockers"])
        self.assertEqual(card["metrics"]["deploy_count"], 6)
        self.assertEqual(card["metrics"]["last_restore_drill_age_days"], 5)

        card_de = mod.evaluate_pilot_scorecard(
            partner_name=data["partnerName"],
            window_start=data["windowStart"],
            window_end=data["windowEnd"],
            milestones=data["milestones"],
            metrics=data["metrics"],
            lang="de",
        )
        self.assertEqual(card_de["verdict"], "PRODUKTIONSBEREIT")
        self.assertIn("Compliance-Nachweisquote:", card_de["markdown"])
        self.assertIn("Blocker:** Keine", card_de["markdown"])


if __name__ == "__main__":
    unittest.main()
