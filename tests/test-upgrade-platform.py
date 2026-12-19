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

            # NaN/boolean/string preflight values must fail closed instead of bypassing gates
            pf_nan = pathlib.Path(tmp) / "pf-nan.json"
            pf_nan.write_text('{"status_ok": "false", "last_backup_age_hours": NaN, "max_node_memory_pct": NaN}', encoding="utf-8")
            r_nan = self._run("v1.4.0", "--current-version", "v1.3.0", "--preflight-json", str(pf_nan), "--plan-only")
            self.assertNotEqual(r_nan.returncode, 0)
            self.assertIn("Invalid last_backup_age_hours", r_nan.stderr)
            self.assertIn("Invalid max_node_memory_pct", r_nan.stderr)

        # Embedded credentials in --mirror-repo-url must be refused
        r_creds = self._run(
            "v1.4.0", "--current-version", "v1.3.0",
            "--mirror-repo-url", "https://user:secret@gitlab.corp.example/swirl-cloud.git",
            "--plan-only",
        )
        self.assertNotEqual(r_creds.returncode, 0)

    def test_release_tag_pinning_refuses_main_branch_and_supports_rc_to_ga(self) -> None:
        # Mutable branch target 'main' is strictly refused
        r_main = self._run("main", "--current-version", "v1.0.0", "--plan-only")
        self.assertNotEqual(r_main.returncode, 0)
        self.assertIn("Mutable branch", r_main.stderr)

        # RC -> GA transition emits exact Argo CD release-tag pin patch targeting local GitLab mirror
        r_ga = self._run(
            "v1.0.0",
            "--current-version",
            "v1.0.0-rc.1",
            "--mirror-repo-url",
            "https://gitlab.corp.example/platform/swirl-cloud.git",
            "--plan-only",
        )
        self.assertEqual(r_ga.returncode, 0, r_ga.stderr)
        plan = json.loads(r_ga.stdout)
        self.assertEqual(plan["path"]["upgradeKind"], "rc-to-ga")
        self.assertEqual(plan["argocdReleasePin"]["targetRevision"], "v1.0.0")
        self.assertEqual(
            plan["argocdReleasePin"]["patch"]["spec"]["source"]["repoURL"],
            "https://gitlab.corp.example/platform/swirl-cloud.git",
        )
        self.assertEqual(plan["rollback"]["argocdRollbackPatch"]["targetRevision"], "v1.0.0-rc.1")


if __name__ == "__main__":
    unittest.main()
