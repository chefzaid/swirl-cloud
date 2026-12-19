#!/usr/bin/env python3
"""Tests for catalogue application updates, snapshot-first checkpoints, and automatic rollback (TODO §64 / §45)."""

import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import app_update_checkpoint as auc  # noqa: E402

IMG_V1 = "registry.example.internal/catalog/grist:1.2.0@sha256:" + "1" * 64
IMG_V2_BAD = "registry.example.internal/catalog/grist:1.2.1@sha256:" + "2" * 64
IMG_V2_GOOD = "registry.example.internal/catalog/grist:1.2.2@sha256:" + "3" * 64


class FakeCatalogueRuntime:
    def __init__(self):
        self.version = "1.2.0"
        self.image = IMG_V1
        self.data = {"documents": [{"id": "doc-1", "rows": 42}, {"id": "doc-2", "rows": 7}]}
        self.snapshots = {}

    def checksum(self, _app: str) -> str:
        return hashlib.sha256(json.dumps(self.data, sort_keys=True).encode("utf-8")).hexdigest()

    def snapshot(self, app: str, ver: str) -> str:
        snap_id = f"snap-{app}-{ver}-{len(self.snapshots) + 1}"
        self.snapshots[snap_id] = json.dumps(self.data, sort_keys=True)
        return snap_id

    def restore(self, _app: str, snap_id: str) -> None:
        self.data = json.loads(self.snapshots[snap_id])

    def deploy(self, _app: str, ver: str, image: str) -> None:
        self.version = ver
        self.image = image
        if ver == "1.2.1":
            # Simulate a failed schema migration mutating data before failing health checks
            self.data["documents"].append({"id": "corrupted-migration", "rows": -1})


class AppUpdateCheckpointTests(unittest.TestCase):
    def test_failed_healthcheck_automatically_rolls_back_version_and_restores_exact_data(self):
        rt = FakeCatalogueRuntime()
        before_sha = rt.checksum("grist")

        offer = {
            "app": "grist",
            "from_version": "1.2.0",
            "to_version": "1.2.1",
            "from_image": IMG_V1,
            "to_image": IMG_V2_BAD,
            "summary": "Security fix for CSV formula injection (CVE-2026-9999)",
            "is_security_fix": True,
            "cves": ["CVE-2026-9999"],
        }
        result = auc.apply_update_with_checkpoint(
            offer,
            snapshot_fn=rt.snapshot,
            deploy_fn=rt.deploy,
            health_check_fn=lambda _app, ver: ver != "1.2.1",
            restore_snapshot_fn=rt.restore,
            data_checksum_fn=rt.checksum,
            in_maintenance_window=True,
            max_health_attempts=2,
        )
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual(result["active_version"], "1.2.0")
        self.assertEqual(result["active_image"], IMG_V1)
        self.assertTrue(result["data_integrity_verified"])
        self.assertEqual(rt.version, "1.2.0")
        self.assertEqual(rt.checksum("grist"), before_sha)
        self.assertEqual(len(rt.data["documents"]), 2)
        events = [e["event"] for e in result["audit"]]
        self.assertEqual(events, ["checkpoint.created", "upgrade.applied", "healthcheck.failed", "healthcheck.failed", "rollback.completed"])

    def test_maintenance_window_approval_policy_and_healthy_upgrade(self):
        rt = FakeCatalogueRuntime()
        sec_offer = {
            "app": "grist",
            "from_version": "1.2.0",
            "to_version": "1.2.2",
            "from_image": IMG_V1,
            "to_image": IMG_V2_GOOD,
            "summary": "Security patch release",
            "is_security_fix": True,
        }
        # Outside maintenance window and without explicit admin approval -> deferred
        deferred = auc.apply_update_with_checkpoint(
            sec_offer,
            snapshot_fn=rt.snapshot,
            deploy_fn=rt.deploy,
            health_check_fn=lambda *_: True,
            restore_snapshot_fn=rt.restore,
            in_maintenance_window=False,
            admin_approved=False,
        )
        self.assertEqual(deferred["status"], "defer_until_window")
        self.assertEqual(rt.version, "1.2.0")

        # Non-security feature update inside window still waits for admin approval
        feat_offer = {**sec_offer, "is_security_fix": False, "summary": "New dashboard layout"}
        awaiting = auc.decide_update_action(feat_offer, in_maintenance_window=True, admin_approved=False)
        self.assertEqual(awaiting["action"], "await_admin_approval")

        # Snapshot failure aborts BEFORE touching the live workload
        aborted = auc.apply_update_with_checkpoint(
            sec_offer,
            snapshot_fn=lambda *_: (_ for _ in ()).throw(RuntimeError("Longhorn backup target offline")),
            deploy_fn=rt.deploy,
            health_check_fn=lambda *_: True,
            restore_snapshot_fn=rt.restore,
            admin_approved=True,
        )
        self.assertEqual(aborted["status"], "aborted_snapshot_failed")
        self.assertEqual(rt.version, "1.2.0")

        # Healthy admin-approved upgrade succeeds and preserves checkpoint metadata
        ok = auc.apply_update_with_checkpoint(
            sec_offer,
            snapshot_fn=rt.snapshot,
            deploy_fn=rt.deploy,
            health_check_fn=lambda *_: True,
            restore_snapshot_fn=rt.restore,
            data_checksum_fn=rt.checksum,
            admin_approved=True,
        )
        self.assertEqual(ok["status"], "upgraded")
        self.assertEqual(ok["active_version"], "1.2.2")
        self.assertEqual(rt.version, "1.2.2")
        self.assertIsNotNone(ok["checkpoint"]["snapshot_id"])

        # Reject unpinned mutable image tags, newline-suffixed images, and bool health attempts
        with self.assertRaises(auc.UpdateCheckpointError):
            auc.validate_offer({**sec_offer, "to_image": "registry.example.internal/catalog/grist:latest"})
        with self.assertRaises(auc.UpdateCheckpointError):
            auc.validate_offer({**sec_offer, "to_image": IMG_V2_GOOD + "\n--evil"})
        with self.assertRaises(auc.UpdateCheckpointError):
            auc.validate_offer({**sec_offer, "is_security_fix": "false"})
        with self.assertRaises(auc.UpdateCheckpointError):
            auc.validate_offer({**sec_offer, "cves": "CVE-2026-9999"})
        # String "false" admin_approved must not auto-apply a feature update
        str_false_dec = auc.decide_update_action(
            feat_offer, admin_approved="false", in_maintenance_window=True  # type: ignore[arg-type]
        )
        self.assertEqual(str_false_dec["action"], "await_admin_approval")
        with self.assertRaises(auc.UpdateCheckpointError):
            auc.apply_update_with_checkpoint(
                sec_offer,
                snapshot_fn=rt.snapshot,
                deploy_fn=rt.deploy,
                health_check_fn=lambda *_: True,
                restore_snapshot_fn=rt.restore,
                admin_approved=True,
                max_health_attempts=True,
            )


if __name__ == "__main__":
    unittest.main()
