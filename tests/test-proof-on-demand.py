#!/usr/bin/env python3
"""Tests for scripts/run-proof-on-demand.py (5 live-runnable signed auditor proofs, TODO §61)."""

import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/run-proof-on-demand.py"


def load_mod():
    spec = importlib.util.spec_from_file_location("run_proof_on_demand", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ProofOnDemandTests(unittest.TestCase):
    def test_runs_all_five_proofs_signs_with_ed25519_and_catches_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "bundle"
            cmd = [sys.executable, "-W", "error::ResourceWarning", str(SCRIPT), "--output", str(out), "--json"]

            sign_key = None
            allowed_signers = None
            if shutil.which("ssh-keygen"):
                sign_key = Path(tmp) / "auditor_ed25519"
                subprocess.run(
                    ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(sign_key), "-C", "auditor@swirl.test"],
                    check=True, capture_output=True,
                )
                allowed_signers = Path(tmp) / "allowed_signers"
                pub = Path(f"{sign_key}.pub").read_text(encoding="utf-8").strip()
                allowed_signers.write_text(f"auditor@swirl.test {pub}\n", encoding="utf-8")
                cmd.extend(["--sign-key", str(sign_key)])

            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(report["passed"])
            self.assertEqual(report["total"], 5)
            self.assertEqual(report["failed"], 0)

            mod = load_mod()
            ver = mod.verify_proof_bundle(out, allowed_signers=allowed_signers)
            self.assertTrue(ver["valid"], ver)
            if sign_key is not None:
                self.assertTrue(ver["signed"])

            # Tamper a byte in proof-report.json -> verification must fail!
            rep_file = out / "proof-report.json"
            orig_rep = rep_file.read_text(encoding="utf-8")
            rep_file.write_text(orig_rep + " ", encoding="utf-8")
            bad = mod.verify_proof_bundle(out, allowed_signers=allowed_signers)
            self.assertFalse(bad["valid"])
            rep_file.write_text(orig_rep, encoding="utf-8")

            # Signature downgrade ("signed": false while allowed_signers passed) and path traversal must fail!
            mpath = out / "PROOF_MANIFEST.json"
            orig_m = json.loads(mpath.read_text(encoding="utf-8"))
            if allowed_signers is not None:
                mpath.write_text(json.dumps({**orig_m, "signed": False}), encoding="utf-8")
                self.assertFalse(mod.verify_proof_bundle(out, allowed_signers=allowed_signers)["valid"])
                mpath.write_text(json.dumps({**orig_m, "signature_namespace": "other-ns"}), encoding="utf-8")
                self.assertFalse(mod.verify_proof_bundle(out, allowed_signers=allowed_signers)["valid"])
            mpath.write_text(json.dumps({**orig_m, "file": "../outside.json"}), encoding="utf-8")
            self.assertFalse(mod.verify_proof_bundle(out)["valid"])

            # Malformed manifest JSON and symlinked output/bundle directories must be rejected cleanly
            mpath.write_text("{broken", encoding="utf-8")
            self.assertFalse(mod.verify_proof_bundle(out)["valid"])
            sym_out = Path(tmp) / "sym-bundle"
            sym_out.symlink_to(out)
            self.assertFalse(mod.verify_proof_bundle(sym_out)["valid"])
            bad_cli = subprocess.run(
                [sys.executable, str(SCRIPT), "--proof", "policy-denied-workload", "--output", str(sym_out)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(bad_cli.returncode, 1)
            self.assertIn("ERROR:", bad_cli.stderr)


if __name__ == "__main__":
    unittest.main()
