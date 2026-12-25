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

    def test_generates_rfc9116_security_txt_and_signs_verifies_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            key = tmp_path / "trust_ed25519"
            subprocess.run(
                ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key)],
                check=True, capture_output=True, text=True,
            )
            pub = Path(f"{key}.pub").read_text(encoding="utf-8").strip()
            allowed = tmp_path / "allowed_signers"
            allowed.write_text(f"trust-page@swirl-cloud {pub}\n", encoding="utf-8")

            cfg = tmp_path / "trust.json"
            cfg.write_text(json.dumps({
                "enabled": True,
                "organizationName": "Acme EU",
                "trustDomain": "trust.acme.eu",
                "assuranceContactEmail": "security@acme.eu",
            }), encoding="utf-8")
            out = tmp_path / "site"

            p_gen = subprocess.run(
                [sys.executable, str(SCRIPT), "--config", str(cfg), "--output", str(out), "--sign-key", str(key), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_gen.returncode, 0, p_gen.stderr)
            sec_txt = (out / ".well-known/security.txt").read_text(encoding="utf-8")
            self.assertIn("Contact: mailto:security@acme.eu", sec_txt)
            self.assertIn("Canonical: https://trust.acme.eu/.well-known/security.txt", sec_txt)
            self.assertIn("Expires: ", sec_txt)
            self.assertTrue((out / "trust.json.sig").is_file())

            # Valid offline verification succeeds
            p_ok = subprocess.run(
                [sys.executable, str(SCRIPT), "--verify", "--output", str(out), "--allowed-signers", str(allowed)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)

            # Tampering trust.json causes verification to fail
            (out / "trust.json").write_text('{"tampered": true}\n', encoding="utf-8")
            p_bad = subprocess.run(
                [sys.executable, str(SCRIPT), "--verify", "--output", str(out), "--allowed-signers", str(allowed)],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(p_bad.returncode, 0)

            # CRLF injection, string "false" enabled, and non-finite availability must be refused
            for bad_cfg in (
                {"enabled": "false"},
                {"enabled": True, "twelveMonthAvailabilityPct": True},
                {"enabled": True, "twelveMonthAvailabilityPct": 150.0},
                {"enabled": True, "trustDomain": "trust.acme.eu\nHiring: https://evil.example"},
                {"enabled": True, "assuranceContactEmail": "sec@acme.eu\nEncryption: https://evil.example/key"},
            ):
                bad_cfg_path = tmp_path / "bad-trust.json"
                bad_cfg_path.write_text(json.dumps(bad_cfg), encoding="utf-8")
                p_inj = subprocess.run(
                    [sys.executable, str(SCRIPT), "--config", str(bad_cfg_path), "--output", str(tmp_path / "inj")],
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(p_inj.returncode, 0)

            # Symlinked output directory and symlinked config file must be refused
            real_out = tmp_path / "real-out"
            real_out.mkdir()
            link_out = tmp_path / "link-out"
            link_out.symlink_to(real_out)
            p_sym_out = subprocess.run(
                [sys.executable, str(SCRIPT), "--config", str(cfg), "--output", str(link_out)],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(p_sym_out.returncode, 0)
            link_cfg = tmp_path / "link-cfg.json"
            link_cfg.symlink_to(cfg)
            p_sym_cfg = subprocess.run(
                [sys.executable, str(SCRIPT), "--config", str(link_cfg), "--output", str(tmp_path / "out-symcfg")],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(p_sym_cfg.returncode, 0)

    def test_collect_live_trust_metadata_gathers_non_sensitive_aggregates_only(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("trust_page", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        def fake_kctl(*args):
            if "swirl-cloud-identity" in args:
                return 0, json.dumps({"data": {"ORGANIZATION_NAME": "Acme EU", "PLATFORM_DOMAIN": "acme.example"}})
            if "swirl-cloud-duties" in args:
                return 0, json.dumps({"data": {"completions": json.dumps({"restore-drill": {"done": "2026-12-18T10:00:00Z"}})}})
            return 1, ""

        def fake_prom(expr):
            if "audit_seal" in expr:
                return 1798070400.0  # 2026-12-24
            if "probe_success" in expr:
                return 0.99945
            return None

        meta = mod.collect_live_trust_metadata(kubectl_runner=fake_kctl, prom_query=fake_prom)
        self.assertEqual(meta["organizationName"], "Acme EU")
        self.assertEqual(meta["trustDomain"], "trust.acme.example")
        self.assertEqual(meta["assuranceContactEmail"], "security@acme.example")
        self.assertEqual(meta["lastRestoreDrill"], "2026-12-18")
        self.assertEqual(meta["lastEvidenceSeal"], "2026-12-24")
        self.assertEqual(meta["twelveMonthAvailabilityPct"], 99.945)


if __name__ == "__main__":
    unittest.main()
