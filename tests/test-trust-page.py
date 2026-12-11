#!/usr/bin/env python3
"""Tests for scripts/generate-trust-page.py (opt-in public Trust Page, TODO §60)."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/generate-trust-page.py"


class TrustPageGeneratorTests(unittest.TestCase):
    def test_off_by_default_refuses_to_publish(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "trust"
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--output", str(out)],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse((out / "index.html").exists())

    def test_generates_self_contained_escaped_html_and_honors_section_allowlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "trust-config.json"
            out_full = Path(tmp) / "full"
            out_min = Path(tmp) / "minimal"

            # Full opt-in config with XSS probe in org name
            cfg.write_text(json.dumps({
                "enabled": True,
                "organizationName": "Acme <script>alert(1)</script> SAS",
                "trustDomain": "trust.acme.example",
                "hostingCountry": "France (EU)",
                "twelveMonthAvailabilityPct": 99.94,
                "lastRestoreDrill": "2026-11-20",
                "lastPentest": "2026-10-15",
                "assuranceContactEmail": "trust@acme.example",
            }), encoding="utf-8")

            p1 = subprocess.run(
                [sys.executable, str(SCRIPT), "--config", str(cfg), "--output", str(out_full), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p1.returncode, 0, p1.stderr)
            html_out = (out_full / "index.html").read_text(encoding="utf-8")
            model = json.loads((out_full / "trust.json").read_text(encoding="utf-8"))

            self.assertGreater(model["controls"]["totalControls"], 20)
            self.assertGreater(len(model["subprocessors"]), 0)
            # Zero raw <script> injection and zero external CDN links
            self.assertNotIn("<script>", html_out)
            self.assertIn("&lt;script&gt;", html_out)
            self.assertNotIn("https://", html_out)
            self.assertIn("99.940%", html_out)
            self.assertIn("Request Assurance Pack", html_out)

            # Restricted sections config hides subprocessors and drills
            cfg.write_text(json.dumps({
                "enabled": True,
                "organizationName": "Private Co",
                "sections": ["hosting", "controls"],
            }), encoding="utf-8")
            p2 = subprocess.run(
                [sys.executable, str(SCRIPT), "--config", str(cfg), "--output", str(out_min), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p2.returncode, 0, p2.stderr)
            min_model = json.loads((out_min / "trust.json").read_text(encoding="utf-8"))
            self.assertIn("hosting", min_model)
            self.assertIn("controls", min_model)
            self.assertNotIn("subprocessors", min_model)
            self.assertNotIn("drills", min_model)


if __name__ == "__main__":
    unittest.main()
