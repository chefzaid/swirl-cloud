#!/usr/bin/env python3
"""Tests for VM lifecycle (stop/start/resize + split metering) and dual-owner VPC peering."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402


class CloudLifecycleAndPeeringTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="swirl-cloud-life-")
        self.addCleanup(self.tmp.cleanup)
        self.driver = cozystack_driver.InMemoryCozystackDriver()
        self.plane = cp.CloudControlPlane(Path(self.tmp.name) / "cloud.db", driver=self.driver)
        self.addCleanup(self.plane.close)

    def test_vm_stop_start_and_resize_with_exact_split_metering_and_no_volume_shrink(self):
        t0 = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(hours=73)  # 10% of 730h month at vm-burstable-1 (9.00 EUR -> 0.90 EUR)
        t2 = t1 + timedelta(hours=73)  # 10% of 730h month at vm-standard-2 (38.00 EUR -> 3.80 EUR)

        vm, _ = self.plane.create_resource(
            org_id="acme", project_id="web", kind="vm", name="api", size="vm-burstable-1", now=t0
        )
        self.plane.reconcile_all(now=t0)

        # Stop sets KubeVirt runStrategy=Halted, start restores Always.
        self.plane.set_resource_state(vm["id"], "stopped", now=t0 + timedelta(minutes=5))
        self.plane.reconcile_all(now=t0 + timedelta(minutes=5))
        kv_stopped = next(m for m in self.driver.applied[vm["id"]] if m["kind"] == "VirtualMachine")
        self.assertEqual(kv_stopped["spec"]["runStrategy"], "Halted")
        self.assertEqual(self.plane.get_resource(vm["id"])["actual_state"], "stopped")

        self.plane.set_resource_state(vm["id"], "running", now=t0 + timedelta(minutes=10))
        self.plane.reconcile_all(now=t0 + timedelta(minutes=10))
        kv_running = next(m for m in self.driver.applied[vm["id"]] if m["kind"] == "VirtualMachine")
        self.assertEqual(kv_running["spec"]["runStrategy"], "Always")

        # Resize upward splits metering cleanly at t1.
        self.plane.resize_resource(vm["id"], "vm-standard-2", now=t1)
        self.plane.reconcile_all(now=t1)
        report = self.plane.metering_report("acme", "web", as_of=t2, role="billing")
        self.assertEqual(len(report["items"]), 2)
        self.assertAlmostEqual(report["total_accrued_eur"], 4.70, places=2)

        # Volumes never shrink.
        vol, _ = self.plane.create_resource(
            org_id="acme", project_id="web", kind="volume", name="db-vol", size="vol-replicated-100", now=t1
        )
        with self.assertRaisesRegex(cp.ControlPlaneError, "Volumes never shrink"):
            self.plane.resize_resource(vol["id"], "vol-replicated-20", now=t2)

    def test_dual_owner_private_endpoint_peering_renders_scoped_network_policy(self):
        net_web, _ = self.plane.create_resource(
            org_id="acme", project_id="web", kind="network", name="web-vpc", spec={"cidr": "10.240.1.0/24"}
        )
        net_data, _ = self.plane.create_resource(
            org_id="acme", project_id="data", kind="network", name="data-vpc", spec={"cidr": "10.240.2.0/24"}
        )
        pg, _ = self.plane.create_resource(
            org_id="acme", project_id="data", kind="postgres", name="orders-db", size="pg-standard-2"
        )
        self.plane.reconcile_all()

        peering = self.plane.request_peering(
            net_web["id"], net_data["id"], endpoint_resource_id=pg["id"], endpoint_port=5432,
            actor="web-dev", role="developer",
        )
        self.assertEqual(peering["status"], "pending")

        # Requester (acme/web) cannot self-approve acme/data's side.
        with self.assertRaises(cp.AuthorizationError):
            self.plane.approve_peering(
                peering["id"], actor="web-owner", role="owner",
                approver_org_id="acme", approver_project_id="web",
            )
        # Non-owner (developer) on target cannot approve.
        with self.assertRaises(cp.AuthorizationError):
            self.plane.approve_peering(
                peering["id"], actor="data-dev", role="developer",
                approver_org_id="acme", approver_project_id="data",
            )
        # Target owner approves -> renders narrow NetworkPolicy on port 5432 to pg resource only.
        approved = self.plane.approve_peering(
            peering["id"], actor="data-owner", role="owner",
            approver_org_id="acme", approver_project_id="data",
        )
        self.assertEqual(approved["peering"]["status"], "active")
        policy = approved["policy"]
        self.assertEqual(policy["metadata"]["namespace"], "tenant-acme-data")
        self.assertEqual(policy["spec"]["podSelector"], {"matchLabels": {"swirl-cloud.io/resource-id": pg["id"]}})
        self.assertEqual(policy["spec"]["ingress"][0]["ports"], [{"protocol": "TCP", "port": 5432}])
        self.assertEqual(
            policy["spec"]["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            "tenant-acme-web",
        )


if __name__ == "__main__":
    unittest.main()
