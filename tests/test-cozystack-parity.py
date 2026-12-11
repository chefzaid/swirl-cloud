#!/usr/bin/env python3
"""Tests for the Cozystack live-substrate adoption parity verifier."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/verify-cozystack-parity.py"
SPEC = importlib.util.spec_from_file_location("verify_cozystack_parity", SCRIPT)
MOD = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MOD)


class CozystackParityTest(unittest.TestCase):
    def test_verify_cozystack_parity_passes_all_12_kinds_and_adrs(self):
        report = MOD.verify_cozystack_parity(ROOT)
        self.assertTrue(report["passed"], msg=report["failures"])
        self.assertEqual(report["verified_kinds"], 12)
        self.assertEqual(report["priced_categories"], 10)
        self.assertEqual(report["failures"], [])

    def test_cli_json_output_exits_zero(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["passed"])
        kinds = {c["check"] for c in payload["checks"]}
        for expected in (
            "adrs_present",
            "addon_catalogue_parity",
            "kind:vm",
            "kind:postgres",
            "kind:kubernetes",
            "kind:network",
            "kind:bucket",
            "kind:valkey",
            "kind:clickhouse",
        ):
            self.assertIn(expected, kinds)


if __name__ == "__main__":
    unittest.main()
