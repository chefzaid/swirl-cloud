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

            # Symlinked or malformed config files fail cleanly with exit 1 and no traceback
            link_cfg = Path(tmp) / "link.env"
            link_cfg.symlink_to(cfg)
            proc_sym = subprocess.run([sys.executable, str(SCRIPT), "--config", str(link_cfg)], capture_output=True, text=True)
            self.assertEqual(proc_sym.returncode, 1)
            self.assertIn("symlinked", proc_sym.stderr.lower())
            self.assertNotIn("Traceback", proc_sym.stderr)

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

    def test_eu_cloud_sovereignty_framework_eight_objectives_and_extended_strict_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 1) Strict SecNumCloud config with energy metering scores >= SEAL-2 across all 8 SOV objectives
            strict_cfg = Path(tmp) / "strict-full.json"
            strict_cfg.write_text(json.dumps({
                "SOVEREIGNTY_MODE": "strict",
                "IAAS_PROVIDER": "3ds-outscale",
                "DATA_COUNTRY": "FR",
                "BACKUP_COUNTRY": "FR",
                "TLS_SOURCE": "acme",
                "ACME_ISSUER_COUNTRY": "DE",
                "K3S_NODE_TRANSPORT": "wireguard",
                "IMAGE_MIRROR_REGISTRY": "registry.internal.fr.example",
                "SMTP_PROVIDER_COUNTRY": "FR",
                "STATUS_PAGE_COUNTRY": "FR",
                "EMAIL_WORKER_CLOUDFLARE": "false",
                "ENERGY_METERING_ENABLED": "true",
            }), encoding="utf-8")
            proc = subprocess.run([sys.executable, str(SCRIPT), "--config", str(strict_cfg), "--json"], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            rep = json.loads(proc.stdout)
            csf = rep["cloudSovereigntyFramework"]
            self.assertEqual([o["id"] for o in csf["objectives"]], [f"SOV-{i}" for i in range(1, 9)])
            self.assertTrue(csf["meetsCommissionTenderFloor"])
            self.assertGreaterEqual(csf["overallSeal"], 2)
            by_id = {o["id"]: o for o in csf["objectives"]}
            self.assertEqual(by_id["SOV-1"]["seal"], 3)
            self.assertEqual(by_id["SOV-2"]["seal"], 3)
            self.assertEqual(by_id["SOV-3"]["seal"], 4)
            self.assertEqual(by_id["SOV-4"]["seal"], 3)
            self.assertEqual(by_id["SOV-5"]["seal"], 3)
            self.assertEqual(by_id["SOV-7"]["seal"], 3)
            self.assertEqual(by_id["SOV-8"]["seal"], 3)
            self.assertGreater(rep["componentJurisdictions"]["total"], 30)

            md_proc = subprocess.run([sys.executable, str(SCRIPT), "--config", str(strict_cfg), "--markdown"], capture_output=True, text=True)
            self.assertEqual(md_proc.returncode, 0, md_proc.stderr)
            self.assertIn("SOV-1", md_proc.stdout)
            self.assertIn("SOV-8", md_proc.stdout)
            self.assertIn("SEAL-2", md_proc.stdout)

            # 2) Extended strict-mode paths (US SMTP relay, US ACME CA, Cloudflare email worker, US status page) are refused
            ext_cfg = Path(tmp) / "strict-ext.json"
            ext_cfg.write_text(json.dumps({
                "SOVEREIGNTY_MODE": "strict",
                "IAAS_PROVIDER": "on-premise-eu",
                "DATA_COUNTRY": "FR",
                "BACKUP_COUNTRY": "FR",
                "TLS_SOURCE": "acme",
                "ACME_ISSUER_COUNTRY": "US",
                "K3S_NODE_TRANSPORT": "wireguard",
                "IMAGE_MIRROR_REGISTRY": "registry.internal.example",
                "SMTP_PROVIDER_COUNTRY": "US",
                "STATUS_PAGE_COUNTRY": "US",
                "EMAIL_WORKER_CLOUDFLARE": "true",
            }), encoding="utf-8")
            bad = subprocess.run([sys.executable, str(SCRIPT), "--config", str(ext_cfg), "--json"], capture_output=True, text=True)
            self.assertEqual(bad.returncode, 1)
            bad_rep = json.loads(bad.stdout)
            self.assertEqual(len(bad_rep["violations"]), 4)
            self.assertEqual(len(bad_rep["nonEuPaths"]), 4)

            # 3) Standard profile with Cloudflare + Tailscale surfaces non-EU paths honestly and scores SEAL-1
            std_cfg = Path(tmp) / "standard.json"
            std_cfg.write_text(json.dumps({
                "SOVEREIGNTY_MODE": "standard",
                "DATA_COUNTRY": "FR",
                "TLS_SOURCE": "cloudflare",
                "K3S_NODE_TRANSPORT": "tailscale",
                "SMTP_PROVIDER_COUNTRY": "US",
            }), encoding="utf-8")
            std = subprocess.run([sys.executable, str(SCRIPT), "--config", str(std_cfg), "--json"], capture_output=True, text=True)
            self.assertEqual(std.returncode, 0)
            std_rep = json.loads(std.stdout)
            self.assertEqual(std_rep["cloudSovereigntyFramework"]["overallSeal"], 1)
            self.assertFalse(std_rep["cloudSovereigntyFramework"]["meetsCommissionTenderFloor"])
            self.assertEqual(len(std_rep["nonEuPaths"]), 3)

    def test_live_sovereignty_collector_reads_cluster_identity_and_transport(self):
        import importlib.util
        from unittest import mock

        spec = importlib.util.spec_from_file_location("sov_mod", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        def fake_runner(cmd, **kwargs):
            s = " ".join(cmd)
            if "swirl-cloud-identity" in s:
                return mock.Mock(returncode=0, stdout=json.dumps({
                    "data": {
                        "PLATFORM_DOMAIN": "corp.example.eu",
                        "TLS_SOURCE": "acme",
                        "GITOPS_REPOSITORY_URL": "https://gitlab.corp.example.eu/platform/cloud.git",
                    }
                }), stderr="")
            if "tailscaled" in s:
                return mock.Mock(returncode=3, stdout="inactive\n", stderr="")
            if "registry-pull-through" in s:
                return mock.Mock(returncode=0, stdout="deployment.apps/registry-mirror-docker\n", stderr="")
            raise AssertionError(f"Unexpected command: {cmd}")

        cfg = mod.collect_live_config(mode="strict", iaas="3ds-outscale", data_country="FR", runner=fake_runner)
        report = mod.evaluate_sovereignty(cfg)
        self.assertTrue(report["passed"], report)
        self.assertEqual("wireguard", cfg["K3S_NODE_TRANSPORT"])
        self.assertEqual("registry.corp.example.eu", cfg["IMAGE_MIRROR_REGISTRY"])
        self.assertTrue(report["cloudSovereigntyFramework"]["meetsCommissionTenderFloor"])


if __name__ == "__main__":
    unittest.main()
