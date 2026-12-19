#!/usr/bin/env python3
"""Tests for ReadWriteMany (RWX) shared file volumes, quota enforcement, and Longhorn backup labels."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402
import shared_volumes as sv  # noqa: E402


class SharedVolumesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.plane = cp.CloudControlPlane(
            str(pathlib.Path(self._tmp.name) / "sv.db"),
            driver=cozystack_driver.InMemoryCozystackDriver(),
        )

    def tearDown(self) -> None:
        self.plane.close()
        self._tmp.cleanup()

    def test_rwx_pvc_rendering_and_backup_labels(self) -> None:
        res = sv.render_shared_volume_claim(
            self.plane, org_id="acme", project_id="cms",
            name="php-media-uploads", size_gib=50, storage_class="longhorn-rwx",
        )
        pvc = res["pvc"]
        self.assertEqual(pvc["spec"]["accessModes"], ["ReadWriteMany"])
        self.assertEqual(pvc["spec"]["storageClassName"], "longhorn-rwx")
        self.assertEqual(pvc["spec"]["resources"]["requests"]["storage"], "50Gi")
        self.assertEqual(pvc["metadata"]["labels"]["recurring-job-group.longhorn.io/default"], "enabled")
        self.assertIn("S3 object storage", res["advisory"])

    def test_rwo_class_and_quota_overflow_refused(self) -> None:
        # RWO-only storage class refused
        with self.assertRaises(sv.SharedVolumeError):
            sv.render_shared_volume_claim(
                self.plane, org_id="acme", project_id="cms",
                name="bad-rwo", size_gib=20, storage_class="linstor-nvme",
            )

        # Quota cap enforced
        self.plane.set_quota("acme", "cms", {"volume_gib": 40}, actor="root", role="owner")
        with self.assertRaises(cp.QuotaExceededError):
            sv.render_shared_volume_claim(
                self.plane, org_id="acme", project_id="cms",
                name="too-big", size_gib=50, storage_class="longhorn-rwx",
            )

        # Invalid backup_group label and cross-namespace override refused
        with self.assertRaises(sv.SharedVolumeError):
            sv.render_shared_volume_claim(
                self.plane, org_id="acme", project_id="cms",
                name="bad-lbl", size_gib=10, backup_group="bad/label!",
            )
        with self.assertRaises(sv.SharedVolumeError):
            sv.render_shared_volume_claim(
                self.plane, org_id="acme", project_id="cms",
                name="bad-ns", size_gib=10, namespace="infra",
            )
        with self.assertRaises(sv.SharedVolumeError):
            sv.render_shared_volume_claim(
                self.plane, org_id="acme", project_id="cms",
                name="bad-nl\n", size_gib=10,
            )


if __name__ == "__main__":
    unittest.main()
