#!/usr/bin/env python3
"""Tests for VM and Volume snapshots, KubeVirt/CSI snapshot manifests, and clone/restore."""

from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402


class CloudSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="swirl-cloud-snap-")
        self.addCleanup(self.tmp.cleanup)
        self.driver = cozystack_driver.InMemoryCozystackDriver()
        self.plane = cp.CloudControlPlane(Path(self.tmp.name) / "cloud.db", driver=self.driver)
        self.addCleanup(self.plane.close)

    def test_vm_and_volume_snapshot_manifests_and_restore_clone(self):
        vm, _ = self.plane.create_resource(
            org_id="acme", project_id="web", kind="vm", name="prod-1", size="vm-burstable-2"
        )
        vol, _ = self.plane.create_resource(
            org_id="acme", project_id="web", kind="volume", name="data-1", size="vol-replicated-20"
        )
        self.plane.reconcile_all()

        vm_snap = self.plane.create_snapshot(vm["id"], name="before-upgrade", retention_days=30, actor="alice")
        self.assertEqual(vm_snap["manifest"]["kind"], "VirtualMachineSnapshot")
        self.assertEqual(vm_snap["manifest"]["spec"]["source"]["kind"], "VirtualMachine")

        vol_snap = self.plane.create_snapshot(vol["id"], name="nightly-1", retention_days=7, actor="alice")
        self.assertEqual(vol_snap["manifest"]["kind"], "VolumeSnapshot")
        self.assertEqual(vol_snap["manifest"]["spec"]["volumeSnapshotClassName"], "longhorn-snapshot")

        # Restore VM snapshot into a brand-new clone VM (keeps original intact and checks quota).
        cloned_vm, _ = self.plane.restore_snapshot(vm_snap["snapshot"]["id"], new_name="prod-1-clone", actor="alice")
        self.plane.reconcile_all()
        self.assertNotEqual(cloned_vm["id"], vm["id"])
        self.assertEqual(cloned_vm["size"], "vm-burstable-2")
        self.assertEqual(cloned_vm["spec"]["restoredFromSnapshotId"], vm_snap["snapshot"]["id"])
        self.assertEqual(self.plane.get_resource(cloned_vm["id"])["actual_state"], "running")

        # Snapshotting an unsupported kind (network) is rejected cleanly.
        net, _ = self.plane.create_resource(org_id="acme", project_id="web", kind="network", name="n1")
        with self.assertRaisesRegex(cp.ControlPlaneError, "vm and volume"):
            self.plane.create_snapshot(net["id"], name="bad")


if __name__ == "__main__":
    unittest.main()
