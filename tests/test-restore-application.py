#!/usr/bin/env python3
"""Tests for ./install.sh --restore --only application (scripts/restore-application.py, TODO §63)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("restore_app", ROOT / "scripts/restore-application.py")
restore_app = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(restore_app)


class RestoreApplicationTests(unittest.TestCase):
    def test_discovery_and_sandbox_vs_in_place_restore_plans(self) -> None:
        def fake_run(cmd, **_kw):
            if "applications.argoproj.io" in cmd:
                return subprocess.CompletedProcess(cmd, 0, json.dumps({
                    "items": [{"metadata": {"name": "shop-prod"}, "spec": {"destination": {"namespace": "apps"}}}]
                }), "")
            if "pvc" in cmd and "apps" in cmd:
                return subprocess.CompletedProcess(cmd, 0, json.dumps({
                    "items": [{
                        "metadata": {"name": "shop-uploads", "labels": {"app.kubernetes.io/part-of": "shop"}},
                        "status": {"phase": "Bound"},
                    }]
                }), "")
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"items": []}), "")

        assets = restore_app.discover_application_assets("shop", runner=fake_run)
        self.assertEqual(["shop-prod"], assets["argocd_applications"])
        self.assertEqual(["apps/shop-uploads"], assets["pvcs"])

        sandbox = restore_app.build_restore_plan("shop", assets=assets, databases=["shop_prod"], from_time="20261213T05")
        self.assertEqual("sandbox", sandbox["mode"])
        self.assertEqual(["restore-database", "restore-volume"], [s["phase"] for s in sandbox["steps"]])
        self.assertNotIn("--in-place", sandbox["steps"][0]["command"])

        in_place = restore_app.build_restore_plan("shop", assets=assets, databases=["shop_prod"], in_place=True)
        self.assertEqual("in-place", in_place["mode"])
        self.assertEqual(
            ["pause-gitops", "restore-database", "restore-volume", "resume-gitops"],
            [s["phase"] for s in in_place["steps"]],
        )
        self.assertIn("--in-place", in_place["steps"][1]["command"])
        self.assertIn("--yes", in_place["steps"][1]["command"])
        self.assertIn("--in-place", in_place["steps"][2]["command"])
        self.assertEqual(
            ["--in-place", "--confirm", "apps/shop-uploads"],
            in_place["steps"][2]["command"][-3:],
        )
        self.assertNotIn("--in-place", sandbox["steps"][1]["command"])

    def test_refuses_unconfirmed_in_place_and_invalid_names_and_wired_in_install_sh(self) -> None:
        r_bad_name = subprocess.run(
            [sys.executable, str(ROOT / "scripts/restore-application.py"), "BAD_APP"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(1, r_bad_name.returncode)

        r_unconfirmed = subprocess.run(
            [sys.executable, str(ROOT / "scripts/restore-application.py"), "shop", "--in-place"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(1, r_unconfirmed.returncode)
        self.assertIn("--confirm shop", r_unconfirmed.stderr)

        install_txt = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn('"--only application"', install_txt)
        self.assertIn("scripts/restore-application.py", install_txt)

        with self.assertRaises(ValueError):
            restore_app.build_restore_plan("shop", assets={"pvcs": [], "argocd_applications": []}, from_time="--evil")
        # Platform namespaces and system DBs must never be targeted by application restore
        with self.assertRaises(ValueError):
            restore_app.discover_application_assets("shop", namespace="infra")
        with self.assertRaises(ValueError):
            restore_app.build_restore_plan("shop", assets={"pvcs": [], "argocd_applications": []}, databases=["postgres"])
        with self.assertRaises(ValueError):
            restore_app.build_restore_plan("shop", assets={"pvcs": ["infra/postgres-data"], "argocd_applications": []})

    def test_explicit_namespace_isolates_discovery_from_prod_and_other_envs(self) -> None:
        def fake_run(cmd, **_kw):
            if "applications.argoproj.io" in cmd:
                return subprocess.CompletedProcess(cmd, 0, json.dumps({
                    "items": [
                        {"metadata": {"name": "shop-int"}, "spec": {"destination": {"namespace": "apps-int"}}},
                        {"metadata": {"name": "shop-uat"}, "spec": {"destination": {"namespace": "apps-uat"}}},
                        {"metadata": {"name": "shop-prod"}, "spec": {"destination": {"namespace": "apps"}}},
                    ]
                }), "")
            if "pvc" in cmd and "apps-int" in cmd:
                return subprocess.CompletedProcess(cmd, 0, json.dumps({
                    "items": [{"metadata": {"name": "shop-data"}, "status": {"phase": "Bound"}}]
                }), "")
            if "pvc" in cmd and "apps" in cmd:
                raise AssertionError("Explicit --namespace apps-int must never query prod namespace apps")
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"items": []}), "")

        assets = restore_app.discover_application_assets("shop", namespace="apps-int", runner=fake_run)
        self.assertEqual(["apps-int"], assets["namespaces"])
        self.assertEqual(["shop-int"], assets["argocd_applications"])
        self.assertEqual(["apps-int/shop-data"], assets["pvcs"])

        # In-place plan with zero DBs and zero PVCs must not pause/resume Argo CD unnecessarily
        empty_in_place = restore_app.build_restore_plan(
            "shop", assets={"pvcs": [], "argocd_applications": ["shop-int"]}, databases=[], in_place=True
        )
        self.assertEqual([], empty_in_place["steps"])


if __name__ == "__main__":
    unittest.main()
