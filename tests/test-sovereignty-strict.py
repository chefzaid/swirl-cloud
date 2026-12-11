#!/usr/bin/env python3
"""Tests for scripts/verify-sovereignty-strict.py (SecNumCloud-on-partner-IaaS & strict EU sovereignty, TODO §33/§60)."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/verify-sovereignty-strict.py"


class SovereigntyStrictTests(unittest.TestCase):
    def test_strict_mode_passes_clean_secnumcloud_partner_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "strict.env"
            cfg.write_text(
                "SOVEREIGNTY_MODE=strict\n"
                "IAAS_PROVIDER=3ds-outscale\n"
                "DATA_COUNTRY=FR\n"
                "BACKUP_COUNTRY=FR\n"
                "TLS_SOURCE=acme\n"
                "K3S_NODE_TRANSPORT=wireguard\n"
                "IMAGE_MIRROR_REGISTRY=registry.internal.fr.example\n"
                "GITHUB_MIRROR_ENABLED=false\n"
                "OUTAGE_WATCH_CLOUDFLARE=false\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--config", str(cfg), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(report["passed"])
            self.assertEqual(report["iaasQualification"], "ANSSI SecNumCloud 3.2")
            self.assertGreater(len(report["externalServices"]), 10)
            self.assertGreater(report["externalServiceCounts"].get("disabled_in_strict_mode", 0), 0)

    def test_strict_mode_refuses_cloudflare_tailscale_github_and_non_eu_storage(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "leaky.json"
            cfg.write_text(json.dumps({
                "SOVEREIGNTY_MODE": "strict",
                "IAAS_PROVIDER": "cloud-temple",
                "DATA_COUNTRY": "US",
                "BACKUP_COUNTRY": "US",
                "TLS_SOURCE": "cloudflare",
                "K3S_NODE_TRANSPORT": "tailscale",
                "GITHUB_MIRROR_ENABLED": "true",
                "OUTAGE_WATCH_CLOUDFLARE": "true",
                "IMAGE_MIRROR_REGISTRY": "",
            }), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--config", str(cfg), "--json"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 1)
            report = json.loads(proc.stdout)
            self.assertFalse(report["passed"])
            self.assertEqual(len(report["violations"]), 7)


if __name__ == "__main__":
    unittest.main()
