#!/usr/bin/env python3
"""Tests for L4 load balancers, floating public IPs, SMTP port-25 abuse guard, and org suspension."""

from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402


class CloudLoadBalancerAndAbuseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="swirl-cloud-lb-")
        self.addCleanup(self.tmp.cleanup)
        self.driver = cozystack_driver.InMemoryCozystackDriver()
        self.plane = cp.CloudControlPlane(Path(self.tmp.name) / "cloud.db", driver=self.driver)
        self.addCleanup(self.plane.close)

    def test_public_ip_and_tcp_udp_load_balancer_render_cleanly(self):
        eip, _ = self.plane.create_resource(
            org_id="acme", project_id="edge", kind="public_ip", name="edge-ip",
            size="ip-ipv4", spec={"reverseDns": "edge.acme.example"},
        )
        lb, _ = self.plane.create_resource(
            org_id="acme", project_id="edge", kind="loadbalancer", name="edge-lb",
            size="lb-standard",
            spec={
                "visibility": "public",
                "floatingIpId": eip["id"],
                "ports": [
                    {"name": "https", "protocol": "TCP", "port": 443, "targetPort": 8443},
                    {"name": "wg", "protocol": "UDP", "port": 51820, "targetPort": 51820},
                ],
            },
        )
        self.plane.reconcile_all()

        eip_doc = self.driver.applied[eip["id"]][0]
        self.assertEqual(eip_doc["kind"], "OvnEip")
        self.assertEqual(eip_doc["metadata"]["annotations"]["swirl-cloud.io/block-smtp-port-25"], "true")
        self.assertEqual(eip_doc["metadata"]["annotations"]["swirl-cloud.io/reverse-dns"], "edge.acme.example")

        lb_doc = self.driver.applied[lb["id"]][0]
        self.assertEqual(lb_doc["kind"], "Service")
        self.assertEqual(lb_doc["spec"]["type"], "LoadBalancer")
        self.assertEqual(lb_doc["spec"]["externalTrafficPolicy"], "Local")
        self.assertEqual([p["protocol"] for p in lb_doc["spec"]["ports"]], ["TCP", "UDP"])

    def test_port_25_abuse_blocked_and_org_suspension_halts_vms_and_revokes_keys(self):
        # Developer cannot open port 25 on a load balancer or egress firewall.
        with self.assertRaisesRegex(cp.AuthorizationError, "port 25"):
            self.plane.create_resource(
                org_id="acme", project_id="mail", kind="loadbalancer", name="spam-lb",
                size="lb-standard", spec={"ports": [{"port": 25, "protocol": "TCP"}]},
                role="developer",
            )
        with self.assertRaisesRegex(cp.AuthorizationError, "port 25"):
            self.plane.create_resource(
                org_id="acme", project_id="mail", kind="firewall", name="spam-fw",
                spec={"egress": [{"port": 25, "protocol": "TCP"}]}, role="developer",
            )

        # Running VM + active API key are halted/revoked on operator suspension.
        vm, _ = self.plane.create_resource(
            org_id="badorg", project_id="p1", kind="vm", name="miner", size="vm-burstable-1"
        )
        self.plane.reconcile_all()
        token = self.plane.create_api_key(
            org_id="badorg", project_id="p1", name="k1", role="developer", actor="ops", actor_role="admin"
        )["token"]
        self.assertIsNotNone(self.plane.authenticate_api_key(token))

        res = self.plane.suspend_organization("badorg", reason="crypto-mining detected", actor="secops", role="admin")
        self.assertEqual(res["stopped_resources"], [vm["id"]])
        self.assertEqual(res["revoked_keys"], 1)
        self.plane.reconcile_all()
        self.assertEqual(self.plane.get_resource(vm["id"])["actual_state"], "stopped")
        self.assertIsNone(self.plane.authenticate_api_key(token))

        with self.assertRaisesRegex(cp.AuthorizationError, "suspended"):
            self.plane.create_resource(org_id="badorg", project_id="p1", kind="vm", name="v2", size="vm-burstable-1")

        self.plane.unsuspend_organization("badorg", actor="secops", role="admin")
        ok_vm, _ = self.plane.create_resource(org_id="badorg", project_id="p1", kind="vm", name="v2", size="vm-burstable-1")
        self.assertTrue(ok_vm["id"].startswith("vm_"))


if __name__ == "__main__":
    unittest.main()
