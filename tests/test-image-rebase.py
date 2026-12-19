#!/usr/bin/env python3
"""Tests for OCI base-image rebase-without-rebuild planner and CVE closure tracking (TODO §56)."""

from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import image_rebase as ir  # noqa: E402


class ImageRebaseTests(unittest.TestCase):
    def test_rebase_swaps_base_layers_preserves_app_layers_and_counts_closed_cves(self) -> None:
        current = {
            "stackId": "io.swirl.stacks.ubuntu-24.04",
            "baseRepo": "registry.eu.internal/base/ubuntu-run",
            "baseDigest": "sha256:" + "1" * 64,
            "baseLayers": ["sha256:" + "a" * 64],
            "appLayers": ["sha256:" + "d" * 64, "sha256:" + "e" * 64],
        }
        patched = {
            "stackId": "io.swirl.stacks.ubuntu-24.04",
            "repo": "registry.eu.internal/base/ubuntu-run",
            "digest": "sha256:" + "2" * 64,
            "layers": ["sha256:" + "b" * 64],
        }
        old_cves = [
            {"id": "CVE-2026-0001", "severity": "CRITICAL"},
            {"id": "CVE-2026-0002", "severity": "HIGH"},
            {"id": "CVE-2026-0003", "severity": "LOW"},
        ]
        new_cves = [{"id": "CVE-2026-0003", "severity": "LOW"}]

        plan = ir.plan_oci_rebase(
            app_name="billing-api",
            app_image_ref="registry.eu.internal/apps/billing-api@sha256:" + "9" * 64,
            current_manifest=current,
            new_base_manifest=patched,
            old_cves=old_cves,
            new_cves=new_cves,
        )
        self.assertFalse(plan["sourceRebuildRequired"])
        self.assertEqual(plan["preservedAppLayers"], current["appLayers"])
        self.assertEqual(plan["rebasedManifest"]["layers"][0], "sha256:" + "b" * 64)
        self.assertEqual(plan["rebasedManifest"]["layers"][1:], current["appLayers"])
        self.assertEqual(plan["vulnerabilitiesClosed"]["total"], 2)
        self.assertEqual(plan["vulnerabilitiesClosed"]["bySeverity"]["CRITICAL"], 1)
        self.assertEqual(plan["vulnerabilitiesClosed"]["bySeverity"]["HIGH"], 1)
        self.assertIn("crane rebase", plan["craneCommand"])

        # Registry with explicit port preserves host:port in rebasedImageRef
        port_plan = ir.plan_oci_rebase(
            app_name="billing-api",
            app_image_ref="registry.eu.internal:5000/apps/billing-api:1.2.3",
            current_manifest=current,
            new_base_manifest=patched,
        )
        self.assertTrue(port_plan["rebasedImageRef"].startswith("registry.eu.internal:5000/apps/billing-api@sha256:"))

    def test_incompatible_abi_stack_refused(self) -> None:
        with self.assertRaisesRegex(ir.ImageRebaseError, "ABI stack mismatch"):
            ir.plan_oci_rebase(
                app_name="api",
                app_image_ref="registry.eu.internal/apps/api@sha256:" + "9" * 64,
                current_manifest={
                    "stackId": "io.swirl.stacks.ubuntu-24.04",
                    "baseDigest": "sha256:" + "1" * 64,
                    "baseLayers": ["sha256:" + "a" * 64],
                    "appLayers": ["sha256:" + "d" * 64],
                },
                new_base_manifest={
                    "stackId": "io.swirl.stacks.alpine-3.21",
                    "digest": "sha256:" + "2" * 64,
                    "layers": ["sha256:" + "b" * 64],
                },
            )


if __name__ == "__main__":
    unittest.main()
