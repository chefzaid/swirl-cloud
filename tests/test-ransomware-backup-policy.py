#!/usr/bin/env python3
"""Tests for ransomware-resilient WORM / S3 Object-Lock backup policy verifier."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import ransomware_backup_policy as rbp  # noqa: E402


class RansomwareBackupPolicyTest(unittest.TestCase):
    def test_generated_operational_and_legal_archive_policies_pass_verification(self):
        cfg = rbp.render_object_lock_config(retention_days=35)
        pol = rbp.render_append_only_writer_policy("swirl-offsite-backups", prefix="cluster-01/")
        res = rbp.verify_backup_target_resilience(cfg, pol)
        self.assertTrue(res["passed"], msg=res["failures"])
        self.assertEqual(res["lock_mode"], "COMPLIANCE")

        legal_cfg = rbp.render_object_lock_config(retention_days=3650, legal_archive=True)
        legal_res = rbp.verify_backup_target_resilience(legal_cfg, pol, legal_archive=True)
        self.assertTrue(legal_res["passed"], msg=legal_res["failures"])

    def test_rejects_governance_mode_short_retention_and_delete_capable_writer(self):
        with self.assertRaises(rbp.BackupResilienceError):
            rbp.render_object_lock_config(retention_days=7)

        bad_cfg = {
            "ObjectLockEnabled": "Enabled",
            "Versioning": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 14}},
        }
        bad_pol = {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:PutObject", "s3:DeleteObject"], "Resource": "*"}
            ],
        }
        res = rbp.verify_backup_target_resilience(bad_cfg, bad_pol)
        self.assertFalse(res["passed"])
        joined = " | ".join(res["failures"])
        self.assertIn("COMPLIANCE", joined)
        self.assertIn("s3:DeleteObject", joined)
        self.assertIn("non-TLS", joined)

        # Wildcard / case-variant destructive IAM actions (*, s3:Delete*, S3:DeleteObject) must also fail
        good_cfg = rbp.render_object_lock_config(retention_days=35)
        for bad_act in ("*", "s3:Delete*", "S3:DeleteObject"):
            pol_wild = {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": ["s3:PutObject", bad_act], "Resource": "*"},
                    {"Effect": "Deny", "Action": sorted(rbp.FORBIDDEN_WRITER_ACTIONS - {"s3:*"}), "Resource": "*"},
                    {"Effect": "Deny", "Action": "s3:*", "Resource": "*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
                ],
            }
            res_w = rbp.verify_backup_target_resilience(good_cfg, pol_wild)
            self.assertFalse(res_w["passed"], f"Should fail for destructive action {bad_act}")
        with self.assertRaises(rbp.BackupResilienceError):
            rbp.render_append_only_writer_policy("bad/bucket*")
        with self.assertRaises(rbp.BackupResilienceError):
            rbp.render_append_only_writer_policy("swirl-backups", prefix="cluster/*")

        # Narrow TLS deny (only s3:GetObject, not s3:*) and Allow+NotAction must fail
        narrow_tls = {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "NotAction": "s3:ListBucket", "Resource": "*"},
                {"Effect": "Deny", "Action": sorted(rbp.FORBIDDEN_WRITER_ACTIONS - {"s3:*"}), "Resource": "*"},
                {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
            ],
        }
        res_nt = rbp.verify_backup_target_resilience(good_cfg, narrow_tls)
        self.assertFalse(res_nt["passed"])
        self.assertIn("NotAction", " | ".join(res_nt["failures"]))
        self.assertIn("non-TLS", " | ".join(res_nt["failures"]))
        with self.assertRaises(rbp.BackupResilienceError):
            rbp.render_object_lock_config(retention_days=35, legal_archive="false")  # type: ignore[arg-type]
        with self.assertRaises(rbp.BackupResilienceError):
            rbp.render_append_only_writer_policy("swirl-backups\n")


if __name__ == "__main__":
    unittest.main()
