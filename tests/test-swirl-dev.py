#!/usr/bin/env python3
"""Tests for the 5-minute swirl-dev local sandbox and OpenTofu HCL exporter."""

import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]


class SwirlDevSandboxTests(unittest.TestCase):
    def test_swirl_dev_seeds_full_stack_exports_cozystack_and_opentofu(self):
        with tempfile.TemporaryDirectory(prefix="swirl-dev-test-") as tmp:
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts/swirl-dev.py"), "--state-dir", tmp],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            summary = json.loads(proc.stdout)
            self.assertEqual(summary["hosts"], 2)
            self.assertEqual(summary["resources"], 8)
            self.assertTrue(summary["drift_in_sync"])
            self.assertGreater(summary["monthly_committed_eur"], 0)

            keys_path = Path(summary["keys_file"])
            self.assertEqual(stat.S_IMODE(keys_path.stat().st_mode), 0o600)
            keys = json.loads(keys_path.read_text())
            self.assertTrue(keys["admin_token"].startswith("swirl_k_"))
            self.assertTrue(keys["developer_token"].startswith("swirl_k_"))
            self.assertTrue(keys["mcp_readonly_token"].startswith("swirl_k_"))
            console_html = (Path(summary["console_dir"]) / "index.html").read_text()
            self.assertIn('data-default-org="demo"', console_html)
            self.assertIn('data-default-project="starter"', console_html)

            manifests = [d for d in yaml.safe_load_all(Path(summary["manifests_file"]).read_text()) if d]
            kinds = {d["kind"] for d in manifests}
            self.assertTrue({"VirtualMachine", "Subnet", "NetworkPolicy", "PersistentVolumeClaim",
                             "Cluster", "TenantControlPlane", "MachineDeployment",
                             "BucketClaim", "VirtualMachineInstance"}.issubset(kinds))

            tf_text = Path(summary["opentofu_file"]).read_text()
            self.assertIn('resource "swirlcloud_network" "starter_vpc"', tf_text)
            self.assertIn('network_id = swirlcloud_network.starter_vpc.id', tf_text)
            self.assertIn('resource "swirlcloud_postgres" "starter_pg"', tf_text)
            self.assertIn('resource "swirlcloud_kubernetes" "starter_k8s"', tf_text)

            # Re-running swirl-dev on the same state-dir is idempotent (no duplicate resources).
            proc2 = subprocess.run(
                [sys.executable, str(ROOT / "scripts/swirl-dev.py"), "--state-dir", tmp],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            self.assertEqual(json.loads(proc2.stdout)["resources"], 8)

            # CLI export-tofu matches the exported file.
            cli_tf = subprocess.check_output(
                [sys.executable, str(ROOT / "scripts/swirl-cli.py"), "--db", summary["db_path"],
                 "--org", "demo", "--project", "starter", "export-tofu"],
                text=True,
            )
            self.assertEqual(cli_tf.strip(), tf_text.strip())


if __name__ == "__main__":
    unittest.main()
