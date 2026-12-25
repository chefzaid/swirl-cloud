#!/usr/bin/env python3
"""Tests for secure-by-default product baseline and recorded decisions (TODO §63 / §32)."""

from datetime import date
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import secure_defaults as sd  # noqa: E402

CLI = ROOT / "scripts/check-secure-defaults.py"


class SecureDefaultsTests(unittest.TestCase):
    def test_default_product_profile_passes_all_controls_with_zero_exceptions(self):
        result = sd.evaluate_secure_defaults(sd.default_product_config(), today=date(2026, 12, 13))
        self.assertTrue(result["compliant"])
        self.assertTrue(result["zero_exception_default"])
        self.assertEqual(result["counts"]["enforced"], 7)
        self.assertEqual(result["counts"]["accepted_exception"], 0)
        self.assertEqual(result["counts"]["unrecorded_deviation"], 0)

        proc = subprocess.run([sys.executable, str(CLI), "--default-profile", "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["zero_exception_default"])

    def test_relaxing_controls_requires_valid_non_expired_recorded_decision(self):
        observed = dict(sd.default_product_config())
        observed["alert-notifications"] = False
        observed["admin-mfa"] = False

        # Without recorded decisions -> unrecorded_deviation (fails audit)
        unrecorded = sd.evaluate_secure_defaults(observed, today=date(2026, 12, 13))
        self.assertFalse(unrecorded["compliant"])
        self.assertEqual(unrecorded["counts"]["unrecorded_deviation"], 2)

        # With valid recorded decisions -> accepted_exception (passes & surfaces in evidence pack)
        decisions = {
            "decisions": [
                {
                    "control": "alert-notifications",
                    "owner": "platform-owner",
                    "reason": "Owner keeps notifications paused during initial single-node evaluation.",
                    "decided_at": "2026-12-06",
                    "review_by": "2027-03-06",
                },
                {
                    "control": "admin-mfa",
                    "owner": "platform-owner",
                    "reason": "Single-node lab keeps admin MFA optional until hardware keys arrive.",
                    "decided_at": "2026-12-06",
                    "review_by": "2027-03-06",
                },
            ]
        }
        accepted = sd.evaluate_secure_defaults(observed, decisions, today=date(2026, 12, 13))
        self.assertTrue(accepted["compliant"])
        self.assertFalse(accepted["zero_exception_default"])
        self.assertEqual(accepted["counts"]["accepted_exception"], 2)
        md = sd.render_evidence_markdown(accepted)
        self.assertIn("accepted_exception", md)
        self.assertIn("platform-owner", md)
        self.assertIn("2027-03-06", md)

        # Past review_by -> expired_exception (fails audit via CLI with exit code 1)
        with tempfile.TemporaryDirectory() as tmp:
            cfg_p = Path(tmp) / "obs.yaml"
            dec_p = Path(tmp) / "dec.yaml"
            cfg_p.write_text(yaml.safe_dump(observed), encoding="utf-8")
            dec_p.write_text(yaml.safe_dump(decisions), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(CLI), "--config", str(cfg_p), "--decisions", str(dec_p), "--date", "2027-04-01", "--json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 1)
            expired = json.loads(proc.stdout)
            self.assertEqual(expired["counts"]["expired_exception"], 2)

    def test_every_control_maps_to_real_compliance_catalog_id(self):
        catalog = yaml.safe_load((ROOT / "k8s/files/compliance-controls.yaml").read_text(encoding="utf-8"))
        catalog_ids = {c["id"] for c in catalog["controls"]}
        for spec in sd.SECURE_BY_DEFAULT_CONTROLS:
            self.assertIn(spec["compliance_control"], catalog_ids)


    def test_non_boolean_int_values_fail_boolean_controls(self):
        # Non-boolean int 1/0 must not satisfy boolean controls (Python 1 == True quirk)
        obs_int = dict(sd.default_product_config())
        obs_int["admin-mfa"] = 1
        obs_int["ssh-key-only"] = 0
        res_int = sd.evaluate_secure_defaults(obs_int, today=date(2026, 12, 13))
        self.assertFalse(res_int["compliant"])
        self.assertEqual(res_int["counts"]["unrecorded_deviation"], 2)
        # Markdown table escaping for pipe/newline in decision owner & reason
        obs_md = dict(sd.default_product_config())
        obs_md["admin-mfa"] = False
        md_ev = sd.evaluate_secure_defaults(
            obs_md,
            [{"control": "admin-mfa", "owner": "ops|lead", "reason": "Lab exception |\nwith pipe and newline",
              "decided_at": "2026-12-06", "review_by": "2027-03-06"}],
            today=date(2026, 12, 13),
        )
        md_out = sd.render_evidence_markdown(md_ev)
        self.assertIn(r"ops\|lead", md_out)
        self.assertNotIn("\nwith pipe", md_out)

    def test_live_collector_parses_all_seven_controls_offline(self):
        import importlib.util
        from unittest import mock

        spec = importlib.util.spec_from_file_location("check_sd_cli", CLI)
        cli_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli_mod)

        def fake_runner(cmd, **kwargs):
            s = " ".join(cmd)
            if "admin-mfa.py" in s:
                return mock.Mock(returncode=0, stdout="platform-admins in realm staff:\n  ada: TOTP configured\n", stderr="")
            if "sshd" in s:
                return mock.Mock(returncode=0, stdout="passwordauthentication no\n", stderr="")
            if "alertmanager" in s:
                return mock.Mock(returncode=0, stdout=json.dumps({"config": {"original": "route:\n  receiver: platform-email\n"}}), stderr="")
            if "is-enabled" in s:
                return mock.Mock(returncode=0, stdout="enabled\n", stderr="")
            if "test -s" in s:
                return mock.Mock(returncode=0, stdout="", stderr="")
            if "validatingadmissionpolicybindings" in s:
                return mock.Mock(returncode=0, stdout=json.dumps({
                    "items": [{"spec": {"policyName": "swirl-cloud-application-workloads", "validationActions": ["Deny"]}}]
                }), stderr="")
            if "networkpolicies" in s:
                return mock.Mock(returncode=0, stdout=json.dumps({
                    "items": [{"spec": {"podSelector": {}, "policyTypes": ["Egress"]}}]
                }), stderr="")
            raise AssertionError(f"Unexpected command: {cmd}")

        with mock.patch.object(Path, "stat", side_effect=PermissionError("denied")), \
                mock.patch.object(cli_mod.os, "geteuid", return_value=1000):
            observed = cli_mod.collect_live_observed(runner=fake_runner)
        result = sd.evaluate_secure_defaults(observed, today=date(2026, 12, 25))
        self.assertTrue(result["zero_exception_default"], observed)
        self.assertEqual(7, result["counts"]["enforced"])

    def test_load_data_file_rejects_symlinks_and_malformed_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "real.yaml"
            target.write_text("admin-mfa: true\n", encoding="utf-8")
            link = Path(tmp) / "link.yaml"
            link.symlink_to(target)
            with self.assertRaises(sd.SecureDefaultsError):
                sd.load_data_file(link)
            bad = Path(tmp) / "bad.json"
            bad.write_text("{not-json", encoding="utf-8")
            with self.assertRaises(sd.SecureDefaultsError):
                sd.load_data_file(bad)
        with self.assertRaises(sd.SecureDefaultsError):
            sd.evaluate_secure_defaults(["not-a-dict"])  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
