#!/usr/bin/env python3
"""Tests for read-only Auditor's Room & governance registers assembler."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import auditor_room as ar  # noqa: E402


class AuditorRoomTest(unittest.TestCase):
    def test_renders_zero_cdn_html_and_sha256_manifest_for_all_27_iso27001_controls(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = ar.render_auditor_room(
                output_dir=tmp,
                organization="Acme <Sovereign> EU",
                framework="iso27001",
                as_of="2026-06-01",
                policies=[
                    {"id": "it-charter", "title": "IT Charter", "version": "2.1", "approved_by": "CEO", "total_staff": 40, "accepted_staff": 40},
                ],
                people={"joiners_trained_pct": 100.0, "leaver_revocation_sla_hours": 4.0, "max_observed_leaver_hours": 1.5},
                suppliers=[
                    {"name": "OVHcloud", "data_class": "confidential", "certificate": "ISO 27001 / SecNumCloud", "review_due_date": "2026-12-01"},
                ],
                risks=[
                    {"id": "RISK-01", "title": "Ransomware encryption", "owner": "CISO", "treatment": "WORM Object Lock", "review_due_date": "2026-09-01"},
                ],
            )
            self.assertTrue(res["bundle"]["governance"]["audit_ready"])
            self.assertGreaterEqual(res["bundle"]["controls_count"], 25)

            html_text = (Path(tmp) / "index.html").read_text(encoding="utf-8")
            self.assertIn("Acme &lt;Sovereign&gt; EU", html_text)
            self.assertIn("default-src 'none'", html_text)
            self.assertNotIn("https://cdn", html_text)
            self.assertIn("People (Joiner / Leaver Compliance)", html_text)
            self.assertIn("100.0%", html_text)
            self.assertIn("Supplier Register", html_text)
            self.assertIn("OVHcloud", html_text)
            self.assertIn("Risk Register", html_text)
            self.assertIn("RISK-01", html_text)
            self.assertIn("WORM Object Lock", html_text)

            manifest = json.loads((Path(tmp) / "MANIFEST.json").read_text(encoding="utf-8"))
            self.assertEqual(len(manifest["files"]["index.html"]), 64)
            self.assertEqual(len(manifest["files"]["auditor-room.json"]), 64)

    def test_flags_overdue_supplier_risk_incomplete_policy_and_leaver_sla_breach(self):
        gov = ar.evaluate_governance_registers(
            as_of="2026-06-01",
            policies=[
                {"id": "it-charter", "title": "IT Charter", "version": "2.0", "total_staff": 20, "accepted_staff": 18},
            ],
            people={"joiners_trained_pct": 90.0, "leaver_revocation_sla_hours": 4.0, "max_observed_leaver_hours": 12.0},
            suppliers=[
                {"name": "OldVendor", "review_due_date": "2026-01-15"},
            ],
            risks=[
                {"id": "RISK-09", "title": "Unowned risk", "owner": "", "review_due_date": "2026-02-01"},
            ],
        )
        self.assertFalse(gov["audit_ready"])
        self.assertEqual(len(gov["findings"]), 6)

        with self.assertRaises(ar.AuditorRoomError):
            ar.evaluate_governance_registers(
                as_of="2026-06-01",
                policies=[{"id": "p", "title": "P", "version": "1", "total_staff": True, "accepted_staff": 1}],
                people={}, suppliers=[], risks=[],
            )
        for bad_people in (
            {"max_observed_leaver_hours": float("nan")},
            {"joiners_trained_pct": float("nan")},
            {"leaver_revocation_sla_hours": True},
        ):
            with self.assertRaises(ar.AuditorRoomError):
                ar.evaluate_governance_registers(
                    as_of="2026-06-01", policies=[], people=bad_people, suppliers=[], risks=[],
                )
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ar.AuditorRoomError):
                ar.render_auditor_room(
                    output_dir=tmp, organization="Acme", framework="iso27001", as_of="2026-06-01",
                    policies=[], people={}, suppliers=[], risks=[],
                    qa_portal_url="https://support.example.eu/qa\nX-Injected: 1",
                )
            # Symlinked output_dir and symlinked index.html inside output_dir must be refused
            sym_dir = Path(tmp) / "sym-out"
            real_dir = Path(tmp) / "real-out"
            real_dir.mkdir()
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(ar.AuditorRoomError):
                ar.render_auditor_room(
                    output_dir=sym_dir, organization="Acme", framework="iso27001", as_of="2026-06-01",
                    policies=[], people={}, suppliers=[], risks=[],
                )
            target = Path(tmp) / "outside.txt"
            target.write_text("do-not-overwrite", encoding="utf-8")
            (Path(tmp) / "index.html").symlink_to(target)
            with self.assertRaises(ar.AuditorRoomError):
                ar.render_auditor_room(
                    output_dir=tmp, organization="Acme", framework="iso27001", as_of="2026-06-01",
                    policies=[], people={}, suppliers=[], risks=[],
                )
            self.assertEqual(target.read_text(encoding="utf-8"), "do-not-overwrite")


if __name__ == "__main__":
    unittest.main()
