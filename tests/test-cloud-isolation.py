#!/usr/bin/env python3
"""Tests for scripts/verify-cloud-isolation.py and cross-tenant IDOR hardening (TODO §50/§55)."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402


class CloudIsolationVerifierTests(unittest.TestCase):
    def test_ephemeral_canary_passes_all_eight_checks(self):
        proc = subprocess.run(
            [sys.executable, "-W", "error::ResourceWarning", str(ROOT / "scripts/verify-cloud-isolation.py"), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        report = json.loads(proc.stdout)
        self.assertTrue(report["passed"])
        self.assertEqual(report["total"], 8)
        self.assertEqual(report["failed"], 0)
        names = {c["name"] for c in report["checks"]}
        self.assertIn("api_cross_project_key_revoke_refused", names)
        self.assertIn("cross_project_peering_self_approval_refused", names)
        self.assertIn("org_suspension_revokes_access", names)

    def test_shared_db_mode_leaves_zero_canary_rows_and_preserves_real_tenants(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "shared.sqlite3"
            plane = cp.CloudControlPlane(db, driver=cozystack_driver.InMemoryCozystackDriver())
            try:
                real_vm, _ = plane.create_resource(
                    org_id="real-org", project_id="prod", kind="vm", name="customer-vm", size="vm-standard-2", role="admin"
                )
                plane.reconcile_all()
            finally:
                plane.close()

            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts/verify-cloud-isolation.py"), "--db", str(db), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

            plane2 = cp.CloudControlPlane(db, driver=cozystack_driver.InMemoryCozystackDriver())
            try:
                remaining_real = plane2.get_resource(real_vm["id"])
                self.assertEqual(remaining_real["name"], "customer-vm")
                leaked = plane2.conn.execute(
                    "SELECT COUNT(*) AS n FROM resources WHERE org_id LIKE 'canary-%'"
                ).fetchone()["n"]
                leaked_keys = plane2.conn.execute(
                    "SELECT COUNT(*) AS n FROM api_keys WHERE org_id LIKE 'canary-%'"
                ).fetchone()["n"]
                leaked_events = plane2.conn.execute(
                    "SELECT COUNT(*) AS n FROM audit_events WHERE org_id LIKE 'canary-%'"
                ).fetchone()["n"]
                self.assertEqual(leaked, 0)
                self.assertEqual(leaked_keys, 0)
                self.assertEqual(leaked_events, 0)
            finally:
                plane2.close()

    def test_revoke_api_key_enforces_project_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(Path(tmp) / "idor.sqlite3")
            try:
                key_b = plane.create_api_key(org_id="org-b", project_id="proj-b", name="b-key", role="admin")
                with self.assertRaises(cp.NotFoundError):
                    plane.revoke_api_key(key_b["key"]["id"], org_id="org-a", project_id="proj-a", actor="alice", role="admin")
                self.assertIsNotNone(plane.authenticate_api_key(key_b["token"]))
                plane.revoke_api_key(key_b["key"]["id"], org_id="org-b", project_id="proj-b", actor="bob", role="admin")
                self.assertIsNone(plane.authenticate_api_key(key_b["token"]))
            finally:
                plane.close()


if __name__ == "__main__":
    unittest.main()
