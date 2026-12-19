#!/usr/bin/env python3
"""Tests for `swirl org move` round-trip portability (hosted -> self-hosted -> hosted) & rollback (TODO §61)."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402
import org_move  # noqa: E402


class OrgMovePortabilityTests(unittest.TestCase):
    def test_round_trip_hosted_to_self_hosted_and_back_plus_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            hosted = cp.CloudControlPlane(str(t / "hosted.db"), driver=cozystack_driver.InMemoryCozystackDriver())
            self_hosted = cp.CloudControlPlane(str(t / "self.db"), driver=cozystack_driver.InMemoryCozystackDriver())
            hosted_return = cp.CloudControlPlane(str(t / "hosted2.db"), driver=cozystack_driver.InMemoryCozystackDriver())
            try:
                # Seed an organization on hosted Swirl Cloud with network, volume, VM, and Postgres
                net, _ = hosted.create_resource(
                    org_id="acme", project_id="prod", kind="network", name="core-net",
                    size="standard", region="eu-west-1", spec={"cidr": "10.60.0.0/24"},
                    actor="alice", role="owner",
                )
                vol, _ = hosted.create_resource(
                    org_id="acme", project_id="prod", kind="volume", name="app-vol",
                    size="vol-replicated-20", region="eu-west-1", actor="alice", role="owner",
                )
                hosted.create_resource(
                    org_id="acme", project_id="prod", kind="vm", name="api-1",
                    size="vm-standard-2", region="eu-west-1",
                    spec={"image": "ubuntu-24.04-lts", "networkId": net["id"], "volumeIds": [vol["id"]]},
                    tags={"env": "prod"}, actor="alice", role="owner",
                )
                hosted.create_resource(
                    org_id="acme", project_id="prod", kind="postgres", name="main-db",
                    size="pg-hobby-1", region="eu-west-1", actor="alice", role="owner",
                )
                fip, _ = hosted.create_resource(
                    org_id="acme", project_id="prod", kind="public_ip", name="edge-ip",
                    size="ip-ipv4", region="eu-west-1", actor="alice", role="owner",
                )
                hosted.create_resource(
                    org_id="acme", project_id="prod", kind="loadbalancer", name="edge-lb",
                    size="lb-standard", region="eu-west-1", spec={"floatingIpId": fip["id"]},
                    actor="alice", role="owner",
                )
                hosted.reconcile_all()

                # 1) Unconfirmed move rolls back cleanly leaving target empty
                rb = org_move.execute_org_move(
                    hosted, self_hosted, "acme",
                    source_offer="hosted-cloud", target_offer="self-hosted",
                    confirm_cutover=False,
                )
                self.assertTrue(rb["rolled_back"])
                self.assertEqual(rb["migrated_resources"], 0)
                self.assertEqual(len(self_hosted.list_resources("acme", "prod", actor="alice", role="owner")), 0)

                # String "false" confirm_cutover must also roll back cleanly
                rb_str = org_move.execute_org_move(
                    hosted, self_hosted, "acme",
                    source_offer="hosted-cloud", target_offer="self-hosted",
                    confirm_cutover="false",  # type: ignore[arg-type]
                )
                self.assertTrue(rb_str["rolled_back"])
                self.assertFalse(rb_str["cutover_confirmed"])

                # 2) Confirmed move hosted -> self-hosted succeeds with exact parity & resolved refs
                m1 = org_move.execute_org_move(
                    hosted, self_hosted, "acme",
                    source_offer="hosted-cloud", target_offer="self-hosted",
                    confirm_cutover=True,
                )
                self.assertTrue(m1["parity_verified"])
                self.assertTrue(m1["cutover_confirmed"])
                self.assertEqual(m1["migrated_resources"], 6)
                dst_map = {r["name"]: r for r in self_hosted.list_resources("acme", "prod", actor="alice", role="owner")}
                self.assertEqual(dst_map["api-1"]["spec"]["networkId"], dst_map["core-net"]["id"])
                self.assertEqual(dst_map["api-1"]["spec"]["volumeIds"], [dst_map["app-vol"]["id"]])
                self.assertEqual(dst_map["edge-lb"]["spec"]["floatingIpId"], dst_map["edge-ip"]["id"])

                # 3) Move back self-hosted -> hosted_return succeeds with identical parity
                m2 = org_move.execute_org_move(
                    self_hosted, hosted_return, "acme",
                    source_offer="self-hosted", target_offer="hosted-cloud",
                    confirm_cutover=True,
                )
                self.assertTrue(m2["parity_verified"])
                self.assertEqual(m2["migrated_resources"], 6)

                # 4) Tampered bundle SHA-256 and scoped token bypass rejected
                bad_bundle = org_move.export_organization_bundle(hosted, "acme")
                bad_bundle["org_id"] = "tampered"
                with self.assertRaises(org_move.OrgMoveError):
                    org_move.verify_bundle_integrity(bad_bundle)
                with self.assertRaises(cp.AuthorizationError):
                    org_move.export_organization_bundle(
                        hosted, "acme", allowed_actions=frozenset({"billing.read"})
                    )
            finally:
                hosted.close()
                self_hosted.close()
                hosted_return.close()


if __name__ == "__main__":
    unittest.main()
