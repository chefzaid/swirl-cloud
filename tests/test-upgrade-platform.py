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

            # Symlinked or malformed --preflight-json must fail cleanly without traceback
            pf_link = pathlib.Path(tmp) / "pf-link.json"
            pf_link.symlink_to(pf)
            r_link = self._run("v1.4.0", "--current-version", "v1.3.0", "--preflight-json", str(pf_link), "--plan-only")
            self.assertNotEqual(r_link.returncode, 0)
            self.assertIn("symlinked", r_link.stderr.lower())
            pf_bad = pathlib.Path(tmp) / "pf-bad.json"
            pf_bad.write_text("{bad-json", encoding="utf-8")
            r_bad = self._run("v1.4.0", "--current-version", "v1.3.0", "--preflight-json", str(pf_bad), "--plan-only")
            self.assertNotEqual(r_bad.returncode, 0)
            self.assertNotIn("Traceback", r_bad.stderr)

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
        self.assertIn("./install.sh --rollback pre-upgrade-v1.0.0", plan["rollback"]["command"])

    def test_signed_bundle_verification_accepts_valid_and_refuses_unsigned_or_tampered(self) -> None:
        import hashlib
        import shutil

        if not shutil.which("ssh-keygen"):
            self.skipTest("ssh-keygen not installed")

        with tempfile.TemporaryDirectory() as tmp:
            td = pathlib.Path(tmp)
            key = td / "release_ed25519"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
            pub = (td / "release_ed25519.pub").read_text(encoding="utf-8").strip()
            allowed = td / "allowed_signers"
            allowed.write_text(f"release {pub}\n", encoding="utf-8")

            bundle = td / "swirl-cloud-v1.4.0"
            bundle.mkdir()
            (bundle / "RELEASE-NOTES.md").write_text("# v1.4.0\n", encoding="utf-8")
            (bundle / "images.txt").write_text("example.org/img@sha256:" + "a" * 64 + "\n", encoding="utf-8")
            files = sorted(p.name for p in bundle.iterdir())
            sums = "".join(f"{hashlib.sha256((bundle / f).read_bytes()).hexdigest()}  {f}\n" for f in files)
            (bundle / "SHA256SUMS").write_text(sums, encoding="utf-8")
            subprocess.run(
                ["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", "swirl-cloud-release", str(bundle / "SHA256SUMS")],
                check=True,
            )

            # Unsigned check refused when --allowed-signers is omitted
            r_nosig = self._run("v1.4.0", "--current-version", "v1.3.0", "--bundle", str(bundle), "--plan-only")
            self.assertNotEqual(0, r_nosig.returncode)
            self.assertIn("unsigned", r_nosig.stderr.lower())

            # Valid signed bundle passes
            r_ok = self._run(
                "v1.4.0", "--current-version", "v1.3.0",
                "--bundle", str(bundle), "--allowed-signers", str(allowed), "--signer", "release", "--plan-only",
            )
            self.assertEqual(0, r_ok.returncode, r_ok.stderr)
            plan = json.loads(r_ok.stdout)
            self.assertTrue(plan["bundleVerification"]["verified"])
            self.assertEqual("release", plan["bundleVerification"]["signer"])

            # Single-byte tamper in bundle payload is refused
            (bundle / "RELEASE-NOTES.md").write_text("# v1.4.0 tampered\n", encoding="utf-8")
            r_bad = self._run(
                "v1.4.0", "--current-version", "v1.3.0",
                "--bundle", str(bundle), "--allowed-signers", str(allowed), "--signer", "release", "--plan-only",
            )
            self.assertNotEqual(0, r_bad.returncode)
            self.assertIn("verification failed", r_bad.stderr.lower())


if __name__ == "__main__":
    unittest.main()
