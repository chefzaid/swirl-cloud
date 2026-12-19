#!/usr/bin/env python3
"""Tests for hypervisor host placement, overcommit, anti-affinity, maintenance drain and retirement."""

from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cloud_placement  # noqa: E402


class CloudPlacementTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="swirl-cloud-place-")
        self.addCleanup(self.tmp.cleanup)
        self.plane = cp.CloudControlPlane(Path(self.tmp.name) / "cloud.db")
        self.addCleanup(self.plane.close)

    def test_anti_affinity_overcommit_and_capacity_enforcement(self):
        h1 = self.plane.enroll_host(
            name="hv-par-1", region="eu-west-1", zone="a", arch="x86_64",
            total_vcpu=4, total_memory_mib=16384, total_disk_gib=400, role="admin",
        )
        h2 = self.plane.enroll_host(
            name="hv-par-2", region="eu-west-1", zone="b", arch="x86_64",
            total_vcpu=4, total_memory_mib=16384, total_disk_gib=400, role="admin",
        )
        # Arm64 host must not receive x86_64 workloads.
        h_arm = self.plane.enroll_host(
            name="hv-arm-1", region="eu-west-1", zone="a", arch="arm64",
            total_vcpu=16, total_memory_mib=65536, total_disk_gib=1000, role="admin",
        )

        # Two VMs in the same anti-affinity group land on distinct x86_64 hosts.
        vm1, _ = self.plane.create_resource(
            org_id="acme", project_id="web", kind="vm", name="web-1", size="vm-standard-2",
            region="eu-west-1", tags={"anti_affinity_group": "web"},
        )
        vm2, _ = self.plane.create_resource(
            org_id="acme", project_id="web", kind="vm", name="web-2", size="vm-standard-2",
            region="eu-west-1", tags={"anti_affinity_group": "web"},
        )
        self.assertEqual({vm1["host_id"], vm2["host_id"]}, {h1["id"], h2["id"]})

        # An arm64 VM explicitly targets the arm64 host.
        vm_arm, _ = self.plane.create_resource(
            org_id="acme", project_id="web", kind="vm", name="arm-1", size="vm-standard-2",
            region="eu-west-1", spec={"arch": "arm64"},
        )
        self.assertEqual(vm_arm["host_id"], h_arm["id"])

        # Shared CPU burstable VM (vcpu=2, overcommit=4.0) uses only 0.5 physical vCPU.
        vm_burst, _ = self.plane.create_resource(
            org_id="acme", project_id="web", kind="vm", name="burst-1", size="vm-burstable-2",
            region="eu-west-1",
        )
        self.assertIn(vm_burst["host_id"], {h1["id"], h2["id"]})

        # Exhaust remaining x86_64 capacity and confirm placement refuses cleanly.
        self.plane.set_quota("acme", "web", {"vcpu": 64, "memory_mib": 131072, "volume_gib": 4000, "monthly_ceiling_eur": 2000.0}, role="admin")
        with self.assertRaises(cloud_placement.CapacityError):
            self.plane.create_resource(
                org_id="acme", project_id="web", kind="vm", name="too-big", size="vm-standard-8",
                region="eu-west-1",
            )

    def test_maintenance_drain_evacuates_and_retire_guards_non_empty_host(self):
        h1 = self.plane.enroll_host(
            name="hv-1", region="eu-west-1", zone="a",
            total_vcpu=8, total_memory_mib=32768, total_disk_gib=500, role="admin",
        )
        h2 = self.plane.enroll_host(
            name="hv-2", region="eu-west-1", zone="b",
            total_vcpu=8, total_memory_mib=32768, total_disk_gib=500, role="admin",
        )
        vm, _ = self.plane.create_resource(
            org_id="acme", project_id="ops", kind="vm", name="db-app", size="vm-standard-2",
            region="eu-west-1",
        )
        self.plane.reconcile_all()
        origin = vm["host_id"]
        peer = h2["id"] if origin == h1["id"] else h1["id"]

        # Retiring a host that still holds a VM must fail.
        with self.assertRaisesRegex(cp.ControlPlaneError, "drain it first"):
            self.plane.retire_host(origin, role="admin")

        # Drain evacuates the VM onto the peer and schedules a durable migrate job.
        drained = self.plane.drain_host(origin, role="admin")
        self.assertEqual(drained["status"], "maintenance")
        self.assertEqual(len(drained["migrations"]), 1)
        self.assertEqual(drained["migrations"][0]["to_host"], peer)
        self.plane.reconcile_all()

        moved = self.plane.get_resource(vm["id"])
        self.assertEqual(moved["host_id"], peer)
        self.assertEqual(moved["actual_state"], "running")

        # Now retirement succeeds cleanly.
        retired = self.plane.retire_host(origin, role="admin")
        self.assertEqual(retired["status"], "retired")

        # Draining the last remaining host with nowhere to move must fail atomically without stranding the VM.
        with self.assertRaises(cloud_placement.CapacityError):
            self.plane.drain_host(peer, role="admin")
        hosts = {h["id"]: h for h in self.plane.list_hosts()}
        self.assertEqual(hosts[peer]["status"], "ready")

    def test_effective_demand_rejects_negative_gpus_and_bad_overcommit(self):
        size_entry = {"vcpu": 2, "memoryMiB": 4096, "rootDiskGiB": 40, "overcommitRatio": 2.0}
        with self.assertRaises(ValueError):
            cloud_placement.effective_demand("vm", size_entry, {"gpus": -1})
        with self.assertRaises(ValueError):
            cloud_placement.effective_demand("vm", size_entry, {"gpus": True})
        with self.assertRaises(ValueError):
            cloud_placement.effective_demand("vm", {**size_entry, "overcommitRatio": 0.0}, {})
        with self.assertRaises(ValueError):
            cloud_placement.effective_demand("vm", {**size_entry, "overcommitRatio": float("nan")}, {})
        with self.assertRaises(ValueError):
            cloud_placement.effective_demand("vm", {**size_entry, "overcommitRatio": True}, {})


if __name__ == "__main__":
    unittest.main()
