#!/usr/bin/env python3
"""Tests for scripts/build-continuity-pack.py (DORA vendor continuity & escrow pack, TODO §61)."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/build-continuity-pack.py"


class ContinuityPackTests(unittest.TestCase):
    def test_builds_signs_verifies_extracts_and_detects_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "escrow-pack"
            cmd = [sys.executable, str(SCRIPT), "build", "--output", str(out), "--json"]

            allowed_signers = None
            if shutil.which("ssh-keygen"):
                key = Path(tmp) / "escrow_ed25519"
                subprocess.run(
                    ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key), "-C", "escrow@swirl.test"],
                    check=True, capture_output=True,
                )
                allowed_signers = Path(tmp) / "allowed_signers"
                pub = Path(f"{key}.pub").read_text(encoding="utf-8").strip()
                allowed_signers.write_text(f"escrow@swirl.test {pub}\n", encoding="utf-8")
                cmd.extend(["--sign-key", str(key)])

            bproc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(bproc.returncode, 0, bproc.stderr)
            built = json.loads(bproc.stdout)
            self.assertGreaterEqual(built["file_count"], 8)

            vcmd = [sys.executable, str(SCRIPT), "verify", str(out), "--json"]
            if allowed_signers:
                vcmd.extend(["--allowed-signers", str(allowed_signers)])
            vproc = subprocess.run(vcmd, capture_output=True, text=True, check=False)
            self.assertEqual(vproc.returncode, 0, vproc.stdout + vproc.stderr)
            ver = json.loads(vproc.stdout)
            self.assertTrue(ver["valid"])

            # Verify source.tar.gz extracts cleanly and contains core build/release scripts.
            with tarfile.open(out / "source.tar.gz", "r:gz") as tf:
                names = set(tf.getnames())
            self.assertIn("scripts/release.py", names)
            self.assertIn("config/cloud-sizes.yaml", names)
            self.assertIn("k8s/Chart.yaml", names)

            # Tamper source.tar.gz -> verify must fail!
            tar_path = out / "source.tar.gz"
            tar_path.write_bytes(tar_path.read_bytes() + b"\x00")
            bad = subprocess.run(vcmd, capture_output=True, text=True, check=False)
            self.assertEqual(bad.returncode, 1)
            bad_res = json.loads(bad.stdout)
            self.assertFalse(bad_res["valid"])
            self.assertTrue(any("source.tar.gz: sha256 mismatch" in e for e in bad_res["errors"]))


if __name__ == "__main__":
    unittest.main()
