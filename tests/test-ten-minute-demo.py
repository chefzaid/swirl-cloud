#!/usr/bin/env python3
"""Tests for scripts/run-ten-minute-demo.py (Ten-Minute Demo qualification harness, TODO §64)."""

import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/run-ten-minute-demo.py"


class TenMinuteDemoTests(unittest.TestCase):
    def test_ten_minute_demo_executes_all_eight_steps_under_budget(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--json"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        result = json.loads(proc.stdout)
        self.assertTrue(result["passed"])
        self.assertLess(result["total_elapsed_seconds"], 60.0)
        self.assertEqual(result["step_count"], 8)
        self.assertEqual(
            [s["id"] for s in result["steps"]],
            [
                "sign_in",
                "add_colleague",
                "deploy_app",
                "provision_database",
                "logs_and_metrics",
                "break_and_rollback",
                "restore_backup_copy",
                "open_evidence",
            ],
        )
        self.assertGreaterEqual(result["audit_event_count"], 5)
        evidence = next(s["detail"] for s in result["steps"] if s["id"] == "open_evidence")
        self.assertIn("bsi_grundschutz", evidence["frameworks"])
        self.assertEqual(evidence["control_count"], 27)

    def test_rejects_non_http_control_plane_url(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--url", "file:///etc/passwd"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Unsupported control-plane URL scheme", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)


if __name__ == "__main__":
    unittest.main()
