#!/usr/bin/env python3
"""Tests for VM rebuild-from-image and audited serial/VNC console sessions."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_console_session as console_mod  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402


class CloudRebuildConsoleTest(unittest.TestCase):
    def _setup_running_vm(self, tmp):
        db = Path(tmp) / "cp.sqlite"
        plane = cp.CloudControlPlane(db, driver=cozystack_driver.InMemoryCozystackDriver())
        t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=timezone.utc)
        plane.enroll_host(
            name="hv-eu-01",
            region="eu-west-1",
            zone="eu-west-1a",
            arch="x86_64",
            total_vcpu=32,
            total_memory_mib=65536,
            total_disk_gib=1000,
            actor="ops",
            role="admin",
            now=t0,
        )
        net, _ = plane.create_resource(
            org_id="acme", project_id="web", kind="network", name="net1",
            size="standard", region="eu-west-1", spec={"cidr": "10.60.0.0/24"},
            actor="alice", role="developer", now=t0,
        )
        vol, _ = plane.create_resource(
            org_id="acme", project_id="web", kind="volume", name="data1",
            size="vol-replicated-20", region="eu-west-1", actor="alice", role="developer", now=t0,
        )
        vm, _ = plane.create_resource(
            org_id="acme", project_id="web", kind="vm", name="app01",
            size="vm-standard-2", region="eu-west-1",
            spec={
                "image": "ubuntu-24.04-lts",
                "networkId": net["id"],
                "volumeIds": [vol["id"]],
                "sshPublicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleTestKey",
            },
            actor="alice", role="developer", now=t0,
        )
        while True:
            job = plane.claim_next_job("worker-1", now=t0)
            if job is None:
                break
            plane.run_job_step(job, "worker-1", now=t0)
        return plane, vm, vol, net, t0

    def test_rebuild_vm_replaces_image_keeps_volumes_and_reconciles_to_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            plane, vm, vol, net, t0 = self._setup_running_vm(tmp)
            self.addCleanup(plane.close)
            rebuilt, job_info = plane.rebuild_vm(
                vm["id"],
                "debian-13",
                actor="alice",
                role="developer",
                now=t0 + timedelta(minutes=5),
            )
            self.assertEqual(rebuilt["actual_state"], "rebuilding")
            self.assertEqual(rebuilt["spec"]["image"], "debian-13")
            self.assertEqual(rebuilt["spec"]["volumeIds"], [vol["id"]])
            self.assertEqual(rebuilt["spec"]["networkId"], net["id"])
            self.assertEqual(rebuilt["spec"]["rebuildCount"], 1)
            self.assertEqual(job_info["image"]["origin"], "official")

            job = plane.claim_next_job("worker-1", now=t0 + timedelta(minutes=6))
            self.assertEqual(job["operation"], "rebuild")
            plane.run_job_step(job, "worker-1", now=t0 + timedelta(minutes=6))
            final_vm = plane.get_resource(vm["id"], actor="alice", role="viewer")
            self.assertEqual(final_vm["actual_state"], "running")

            # Unknown image is refused cleanly
            with self.assertRaises(cp.NotFoundError):
                plane.rebuild_vm(vm["id"], "nonexistent-os-99", actor="alice", role="developer")

    def test_console_session_single_use_hashed_ticket_rbac_and_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            plane, vm, _, _, t0 = self._setup_running_vm(tmp)
            self.addCleanup(plane.close)

            # Viewer cannot open interactive console
            with self.assertRaises(cp.AuthorizationError):
                console_mod.open_console_session(
                    plane, vm["id"], protocol="serial", actor="bob.viewer", role="viewer", now=t0
                )

            issued = console_mod.open_console_session(
                plane, vm["id"], protocol="vnc", ttl_seconds=300,
                actor="alice", role="developer", now=t0,
            )
            ticket = issued["ticket"]
            self.assertTrue(ticket.startswith("swirl_con_"))
            self.assertNotIn(ticket, issued["session"]["websocket_path"])

            # DB stores only hash, never plaintext ticket
            row = plane.conn.execute(
                "SELECT ticket_hash FROM console_sessions WHERE id=?",
                (issued["session"]["session_id"],),
            ).fetchone()
            self.assertNotEqual(row["ticket_hash"], ticket)

            # Redeem once succeeds; second redemption fails (single-use)
            connected = console_mod.redeem_console_ticket(
                plane, ticket, now=t0 + timedelta(seconds=30)
            )
            self.assertEqual(connected["status"], "connected")
            with self.assertRaises(cp.AuthorizationError):
                console_mod.redeem_console_ticket(plane, ticket, now=t0 + timedelta(seconds=35))

            closed = console_mod.close_console_session(
                plane, issued["session"]["session_id"],
                actor="alice", role="developer", now=t0 + timedelta(seconds=150),
            )
            self.assertEqual(closed["duration_seconds"], 120)

            events = plane.list_audit_events("acme", "web", actor="alice", role="viewer")
            actions = [e["action"] for e in events]
            self.assertIn("vm.console.open", actions)
            self.assertIn("vm.console.connect", actions)
            self.assertIn("vm.console.close", actions)

            # Expired ticket is refused
            exp_issued = console_mod.open_console_session(
                plane, vm["id"], protocol="serial", ttl_seconds=60,
                actor="alice", role="developer", now=t0,
            )
            with self.assertRaises(cp.AuthorizationError):
                console_mod.redeem_console_ticket(
                    plane, exp_issued["ticket"], now=t0 + timedelta(seconds=61)
                )

    def test_swirl_cli_vm_rebuild_and_console(self):
        import json
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            plane, vm, _, _, _ = self._setup_running_vm(tmp)
            plane.close()
            db_path = Path(tmp) / "cp.sqlite"
            cli = ROOT / "scripts/swirl-cli.py"

            con = subprocess.run(
                [sys.executable, str(cli), "--db", str(db_path), "--org", "acme", "--project", "web",
                 "--actor", "alice", "--role", "developer", "vm", "console", vm["id"], "--protocol", "serial"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(con.returncode, 0, msg=con.stderr + con.stdout)
            con_data = json.loads(con.stdout)
            self.assertTrue(con_data["ticket"].startswith("swirl_con_"))

            reb = subprocess.run(
                [sys.executable, str(cli), "--db", str(db_path), "--org", "acme", "--project", "web",
                 "--actor", "alice", "--role", "developer", "vm", "rebuild", vm["id"], "--image", "almalinux-9"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(reb.returncode, 0, msg=reb.stderr + reb.stdout)
            reb_data = json.loads(reb.stdout)
            self.assertEqual(reb_data["resource"]["spec"]["image"], "almalinux-9")


if __name__ == "__main__":
    unittest.main()
