#!/usr/bin/env python3
"""Tests for Platform Upgrade orchestrator: N-1 -> N guard, preflight fail-closed gates, and node ordering (TODO §32)."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/upgrade-platform.py"


class UpgradePlatformTests(unittest.TestCase):
    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, str(SCRIPT), *args], text=True, capture_output=True, check=False)

    def test_valid_n_minus_1_to_n_plan_with_checkpoint_and_rolling_nodes(self) -> None:
        r = self._run(
            "v1.4.0", "--current-version", "v1.3.2",
            "--control-plane", "cp-01", "--control-plane", "cp-02",
            "--worker", "wrk-01", "--plan-only",
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        plan = json.loads(r.stdout)
        self.assertEqual(plan["path"]["upgradeKind"], "minor")
        self.assertEqual(plan["checkpoint"], "pre-upgrade-v1.4.0")
        self.assertEqual(plan["rollback"]["restoreTag"], "v1.3.2")

        # Control planes upgrade before workers, checkpoint is first, verify is last
        stage_names = [s["stage"] for s in plan["stages"]]
        self.assertEqual(stage_names[0], "checkpoint")
        self.assertEqual(stage_names[-1], "post-upgrade-verify")
        self.assertLess(stage_names.index("k3s-control-plane-node"), stage_names.index("k3s-worker-node"))

    def test_skipped_minor_downgrade_and_failed_preflight_refused(self) -> None:
        # Skipped minor v1.2.0 -> v1.4.0 refused
        r_skip = self._run("v1.4.0", "--current-version", "v1.2.0", "--plan-only")
        self.assertNotEqual(r_skip.returncode, 0)
        self.assertIn("N-1 -> N", r_skip.stderr)

        # Downgrade refused
        r_down = self._run("v1.3.0", "--current-version", "v1.4.0", "--plan-only")
        self.assertNotEqual(r_down.returncode, 0)
        self.assertIn("Downgrade", r_down.stderr)

        # Failed preflight (stale backup + deprecated API) refused
        with tempfile.TemporaryDirectory() as tmp:
            pf = pathlib.Path(tmp) / "pf.json"
            pf.write_text(json.dumps({
                "status_ok": True,
                "last_backup_age_hours": 48.0,
                "max_node_memory_pct": 60.0,
                "deprecated_apis": ["flowcontrol.apiserver.k8s.io/v1beta2"],
            }), encoding="utf-8")
            r_pf = self._run("v1.4.0", "--current-version", "v1.3.0", "--preflight-json", str(pf), "--plan-only")
            self.assertNotEqual(r_pf.returncode, 0)
            self.assertIn("48.0h old", r_pf.stderr)
            self.assertIn("Deprecated Kubernetes APIs", r_pf.stderr)


if __name__ == "__main__":
    unittest.main()
