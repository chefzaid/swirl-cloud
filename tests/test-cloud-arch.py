#!/usr/bin/env python3
"""Tests for multi-architecture (x86_64 + arm64) placement, control-plane policy, and CI manifest build."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_arch  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402


class CloudArchTests(unittest.TestCase):
    def test_control_plane_stays_x86_64_while_workers_accept_arm64(self) -> None:
        self.assertEqual(cloud_arch.assert_node_role_arch("control-plane", "amd64"), "x86_64")
        self.assertEqual(cloud_arch.assert_node_role_arch("worker", "aarch64"), "arm64")
        self.assertEqual(cloud_arch.assert_node_role_arch("hypervisor", "arm64"), "arm64")

        with self.assertRaises(cloud_arch.ArchMismatchError):
            cloud_arch.assert_node_role_arch("control-plane", "arm64")

    def test_scheduler_never_places_workload_on_wrong_architecture(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(
                str(pathlib.Path(tmp) / "arch.db"),
                driver=cozystack_driver.InMemoryCozystackDriver(),
            )
            try:
                h_x86 = plane.enroll_host(
                    name="hv-x86-01", region="eu-west-1", zone="a", arch="x86_64",
                    total_vcpu=32, total_memory_mib=65536, total_disk_gib=1000,
                    actor="root", role="owner",
                )
                # Only x86_64 enrolled -> arm64 workload MUST be refused
                with self.assertRaises(cloud_arch.ArchMismatchError):
                    cloud_arch.select_arch_matching_host(
                        plane, region="eu-west-1", workload_arch="arm64",
                        vcpu=2, memory_mib=4096, disk_gib=40,
                    )

                # Enroll Ampere arm64 hypervisor -> arm64 lands on arm64, x86_64 lands on x86_64
                h_arm = plane.enroll_host(
                    name="hv-ampere-01", region="eu-west-1", zone="b", arch="arm64",
                    total_vcpu=80, total_memory_mib=131072, total_disk_gib=2000,
                    actor="root", role="owner",
                )
                picked_arm = cloud_arch.select_arch_matching_host(
                    plane, region="eu-west-1", workload_arch="aarch64",
                    vcpu=4, memory_mib=8192, disk_gib=80,
                )
                picked_x86 = cloud_arch.select_arch_matching_host(
                    plane, region="eu-west-1", workload_arch="amd64",
                    vcpu=4, memory_mib=8192, disk_gib=80,
                )
                self.assertEqual(picked_arm["id"], h_arm["id"])
                self.assertEqual(picked_x86["id"], h_x86["id"])
            finally:
                plane.close()

    def test_multiarch_ci_job_and_licence_audit(self) -> None:
        job = cloud_arch.render_multiarch_ci_job("registry.example.eu/app/demo:1.0.0")
        self.assertEqual(job["variables"]["TARGET_PLATFORMS"], "linux/amd64,linux/arm64")
        self.assertTrue(any("buildah manifest push" in s for s in job["script"]))

        audit = cloud_arch.audit_arm64_image_readiness()
        self.assertGreater(audit["total_components"], 10)
        self.assertGreaterEqual(audit["arm64_eligible_count"], 10)


if __name__ == "__main__":
    unittest.main()
