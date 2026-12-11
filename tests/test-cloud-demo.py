#!/usr/bin/env python3
"""Tests for config/demo-terms.yaml and scripts/lib/cloud_demo.py (TODO §55)."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cloud_demo as demo  # noqa: E402
import cozystack_driver  # noqa: E402


class CloudDemoLifecycleTests(unittest.TestCase):
    def test_demo_guardrails_uniqueness_sweep_and_lossless_paid_conversion(self):
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(Path(tmp) / "demo.sqlite3", driver=cozystack_driver.InMemoryCozystackDriver())
            try:
                t0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
                demo_host = plane.enroll_host(
                    name="demo-hv-1", region="eu-west-1", zone="a",
                    total_vcpu=16, total_memory_mib=32768, total_disk_gib=500, role="admin", now=t0,
                )
                paid_host = plane.enroll_host(
                    name="paid-hv-1", region="eu-west-1", zone="b",
                    total_vcpu=64, total_memory_mib=131072, total_disk_gib=2000, role="admin", now=t0,
                )

                # 1. Provision demo org; enforce 1 per verified email AND 1 per company.
                res = demo.provision_demo_account(
                    plane, email="Alice@Acme-Demo.example", company="Acme Demo SAS", org_id="demo-acme", now=t0
                )
                self.assertEqual(res["account"]["status"], "active")
                with self.assertRaises(demo.DemoPolicyError):
                    demo.provision_demo_account(
                        plane, email="alice@acme-demo.example", company="Other Co", org_id="demo-other", now=t0
                    )
                with self.assertRaises(demo.DemoPolicyError):
                    demo.provision_demo_account(
                        plane, email="bob@acme-demo.example", company="Acme Demo SAS", org_id="demo-acme-2", now=t0
                    )

                # 2. Enforce demo size/capability guardrails: no IPv4, no dedicated CPU, allowed burstable VM/PG work.
                with self.assertRaises(demo.DemoPolicyError):
                    demo.create_demo_resource(
                        plane, org_id="demo-acme", kind="public_ip", name="v4", size="ip-ipv4", now=t0
                    )
                with self.assertRaises(demo.DemoPolicyError):
                    demo.create_demo_resource(
                        plane, org_id="demo-acme", kind="vm", name="big", size="vm-standard-2", now=t0
                    )
                vm, _ = demo.create_demo_resource(
                    plane, org_id="demo-acme", kind="vm", name="try-vm", size="vm-burstable-1", now=t0
                )
                db, _ = demo.create_demo_resource(
                    plane, org_id="demo-acme", kind="postgres", name="try-db", size="pg-hobby-1", now=t0
                )
                plane.reconcile_all(now=t0)
                self.assertEqual(plane.get_resource(vm["id"])["actual_state"], "running")

                # 3. Idle suspension & expiry sweep on a second demo org.
                demo.provision_demo_account(
                    plane, email="carol@beta.example", company="Beta Labs", org_id="demo-beta", now=t0
                )
                vm_b, _ = demo.create_demo_resource(
                    plane, org_id="demo-beta", kind="vm", name="idle-vm", size="vm-burstable-1", now=t0
                )
                plane.reconcile_all(now=t0)
                # demo-acme remains active while demo-beta goes idle past 24h.
                demo.record_demo_activity(plane, "demo-acme", now=t0 + timedelta(hours=20))
                idle_sweep = demo.sweep_demo_accounts(plane, now=t0 + timedelta(hours=25))
                self.assertIn("demo-beta", idle_sweep["idle_suspended"])
                self.assertNotIn("demo-acme", idle_sweep["idle_suspended"])
                self.assertEqual(plane.get_resource(vm_b["id"])["desired_state"], "stopped")

                # Extend demo-acme before expiry; let demo-beta expire and then purge after grace.
                ext = demo.extend_demo_account(plane, "demo-acme", extra_days=7, now=t0 + timedelta(days=10))
                self.assertEqual(ext["extended_count"], 1)
                demo.record_demo_activity(plane, "demo-acme", now=t0 + timedelta(days=14, hours=20))

                exp_sweep = demo.sweep_demo_accounts(plane, now=t0 + timedelta(days=15))
                self.assertIn("demo-beta", exp_sweep["expired"])
                self.assertNotIn("demo-acme", exp_sweep["expired"])

                # 4. Lossless conversion of demo-acme to paid at day 16: keeps VM & DB running, moves to paid host!
                conv = demo.convert_demo_to_paid(
                    plane,
                    "demo-acme",
                    new_quota={"vcpu": 32, "memory_mib": 65536, "volume_gib": 1000,
                               "bucket_gib": 1000, "resources": 50, "monthly_ceiling_eur": 2000.0},
                    target_host_id=paid_host["id"],
                    now=t0 + timedelta(days=16),
                )
                self.assertEqual(conv["status"], "converted")
                self.assertIn(vm["id"], conv["kept_resources"])
                self.assertIn(db["id"], conv["kept_resources"])
                self.assertEqual(plane.get_resource(vm["id"])["host_id"], paid_host["id"])
                self.assertEqual(plane.get_resource(vm["id"])["tags"]["tier"], "paid")
                self.assertEqual(plane.get_resource(vm["id"])["actual_state"], "running")

                # Day 23 grace-period sweep purges expired demo-beta while converted demo-acme is untouched.
                purge_sweep = demo.sweep_demo_accounts(plane, now=t0 + timedelta(days=23))
                self.assertIn("demo-beta", purge_sweep["purged"])
                self.assertIsNotNone(plane.get_resource(vm_b["id"])["deleted_at"])
                self.assertIsNone(plane.get_resource(vm["id"])["deleted_at"])

                # Now dedicated CPU & public IPv4 are allowed!
                check_paid = demo.validate_demo_resource_request(plane, "demo-acme", kind="vm", size="vm-standard-4")
                self.assertFalse(check_paid["is_demo"])
                self.assertTrue(check_paid["allowed"])

                funnel = demo.demo_funnel_summary(plane)
                self.assertEqual(funnel["total"], 2)
                self.assertEqual(funnel["converted"], 1)
                self.assertEqual(funnel["conversion_rate_pct"], 50.0)
                self.assertIsNotNone(demo_host["id"])
            finally:
                plane.close()


if __name__ == "__main__":
    unittest.main()
