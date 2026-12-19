#!/usr/bin/env python3
"""Tests for provider capacity auto-order & spending-ceiling planner."""

from datetime import datetime, timezone
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_capacity_orders as cap  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402


class CloudCapacityOrdersTest(unittest.TestCase):
    def test_low_headroom_proposes_order_enforces_ceiling_dual_approval_and_enrolls_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            with cp.CloudControlPlane(
                Path(tmp) / "cp.sqlite",
                driver=cozystack_driver.InMemoryCozystackDriver(),
            ) as plane:
                t0 = datetime(2026, 7, 1, 9, 0, 0, tzinfo=timezone.utc)
                h1 = plane.enroll_host(
                    name="hv-eu-01",
                    region="eu-west-1",
                    zone="eu-west-1a",
                    arch="x86_64",
                    total_vcpu=8,
                    total_memory_mib=32768,
                    total_disk_gib=500,
                    actor="ops",
                    role="admin",
                    now=t0,
                )
                plane.set_quota(
                    "acme", "web",
                    {"vcpu": 32, "memory_mib": 65536, "monthly_ceiling_eur": 2000.0},
                    actor="ops", role="admin",
                )
                plane.create_resource(
                    org_id="acme", project_id="web", kind="vm", name="big-vm",
                    size="vm-standard-8", region="eu-west-1", actor="alice", role="developer", now=t0,
                )

                # Free capacity is 0% -> recommends ovh-advance-2 under 500 EUR ceiling
                ev = cap.evaluate_region_capacity(
                    plane, "eu-west-1",
                    low_free_ratio=0.20,
                    monthly_hardware_ceiling_eur=500.0,
                    current_hardware_spend_eur=109.0,
                )
                self.assertTrue(ev["needs_capacity"])
                self.assertEqual(ev["status"], "order_proposed")
                self.assertEqual(ev["recommended_sku"]["sku"], "ovh-advance-2")

                # Tight ceiling blocks proposal
                blocked = cap.evaluate_region_capacity(
                    plane, "eu-west-1",
                    low_free_ratio=0.20,
                    monthly_hardware_ceiling_eur=150.0,
                    current_hardware_spend_eur=109.0,
                )
                self.assertEqual(blocked["status"], "ceiling_blocked")
                with self.assertRaises(cp.QuotaExceededError):
                    cap.propose_host_order(
                        plane, region="eu-west-1", sku="ovh-advance-2",
                        monthly_hardware_ceiling_eur=150.0, current_hardware_spend_eur=109.0,
                        actor="planner", role="admin", now=t0,
                    )

                order = cap.propose_host_order(
                    plane, region="eu-west-1", sku="ovh-advance-2",
                    monthly_hardware_ceiling_eur=500.0, current_hardware_spend_eur=109.0,
                    actor="planner", role="admin", now=t0,
                )
                self.assertEqual(order["status"], "pending_approval")

                # Self-approval (including case/whitespace variations) and NaN ceilings refused
                with self.assertRaises(cp.AuthorizationError):
                    cap.approve_host_order(plane, order["id"], actor="planner", role="owner", now=t0)
                with self.assertRaises(cp.AuthorizationError):
                    cap.approve_host_order(plane, order["id"], actor=" Planner ", role="owner", now=t0)
                with self.assertRaises(cp.ControlPlaneError):
                    cap.propose_host_order(
                        plane, region="eu-west-1", sku="ovh-advance-2",
                        monthly_hardware_ceiling_eur=float("nan"), current_hardware_spend_eur=0.0,
                        actor="planner", role="admin", now=t0,
                    )

                approved = cap.approve_host_order(plane, order["id"], actor="founder", role="owner", now=t0)
                self.assertEqual(approved["status"], "approved")

                enrolled = cap.enroll_ordered_host(
                    plane, order["id"], host_name="hv-eu-02", zone="eu-west-1b",
                    actor="installer", role="admin", now=t0,
                )
                self.assertEqual(enrolled["status"], "enrolled")
                self.assertEqual(enrolled["host"]["total_vcpu"], 16)
                # Enrolled state must be durably committed and visible to a fresh DB reader
                with cp.CloudControlPlane(Path(tmp) / "cp.sqlite", driver=cozystack_driver.InMemoryCozystackDriver()) as plane2:
                    persisted = plane2.conn.execute(
                        "SELECT status, host_id FROM capacity_orders WHERE id=?", (order["id"],)
                    ).fetchone()
                    self.assertEqual(persisted["status"], "enrolled")
                    self.assertEqual(persisted["host_id"], enrolled["host"]["id"])

                # Busy host cannot be returned to provider
                with self.assertRaises(cp.ControlPlaneError):
                    cap.plan_empty_host_return(plane, h1["id"])

                # Empty maintenance host is safe to return
                plane.drain_host(enrolled["host"]["id"], actor="ops", role="admin", now=t0)
                ret = cap.plan_empty_host_return(plane, enrolled["host"]["id"])
                self.assertTrue(ret["safe_to_return"])


if __name__ == "__main__":
    unittest.main()
