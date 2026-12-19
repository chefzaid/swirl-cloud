#!/usr/bin/env python3
"""Tests for Joiner/Mover/Leaver HR-to-platform identity lifecycle engine."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import jml_lifecycle as jml  # noqa: E402


class JmlLifecycleTest(unittest.TestCase):
    def test_full_joiner_mover_leaver_lifecycle_with_zero_leftover_access(self):
        emp = {"employee_id": "EMP-104", "email": "claire.martin@example.eu"}
        state = jml.InMemoryDirectoryState()
        state.projects["swirl/payments-api"] = emp["email"]
        state.files["/runbooks/payments.md"] = emp["email"]

        # 1. Joiner as operations
        join_plan = jml.plan_joiner(emp, role="operations")
        state.apply(join_plan)
        self.assertIn("platform-admins", state.accounts["keycloak"][emp["email"]]["groups"])
        self.assertIn("maintainers", state.accounts["gitlab"][emp["email"]]["groups"])

        # 2. Mover from operations -> sales strips privileged groups cleanly
        move_plan = jml.plan_mover(emp, old_role="operations", new_role="sales")
        state.apply(move_plan)
        self.assertNotIn("platform-admins", state.accounts["keycloak"][emp["email"]]["groups"])
        self.assertIn("sales", state.accounts["keycloak"][emp["email"]]["groups"])
        self.assertEqual(state.accounts["gitlab"][emp["email"]]["groups"], [])
        self.assertIn("crm-sales", state.accounts["odoo"][emp["email"]]["groups"])

        # 3. Leaver without successor is refused when assets exist
        with self.assertRaises(jml.JmlError):
            jml.plan_leaver(emp, owned_projects=["swirl/payments-api"], successor_email=None)

        # 4. Valid leaver transfers assets, revokes keys/certs/VPN, disables all 6 systems
        leave_plan = jml.plan_leaver(
            emp,
            owned_projects=["swirl/payments-api"],
            owned_files=["/runbooks/payments.md"],
            successor_email="lead.ops@example.eu",
            active_sessions=3,
            active_api_keys=["key_1", "key_2"],
            active_ssh_certs=["cert_99"],
        )
        state.apply(leave_plan)

        for sys_name in jml.SYSTEMS:
            acct = state.accounts[sys_name][emp["email"]]
            self.assertFalse(acct["enabled"], msg=f"{sys_name} still enabled!")
            self.assertEqual(acct["groups"], [])
            self.assertEqual(acct["sessions"], 0)
        self.assertEqual(state.projects["swirl/payments-api"], "lead.ops@example.eu")
        self.assertEqual(state.files["/runbooks/payments.md"], "lead.ops@example.eu")
        self.assertEqual(state.revoked_keys, {"key_1", "key_2"})
        self.assertEqual(state.revoked_certs, {"cert_99"})
        self.assertIn(emp["email"], state.vpn_disabled)
        self.assertEqual(len(state.audit_log), 3)

        # CRLF/whitespace email injection and bool/negative active_sessions refused
        with self.assertRaises(jml.JmlError):
            jml.plan_joiner({"employee_id": "EMP-105", "email": "bob@example.eu\nBcc: evil@x.eu"}, role="engineer")
        with self.assertRaises(jml.JmlError):
            jml.plan_leaver(emp, active_sessions=True)
        with self.assertRaises(jml.JmlError):
            jml.plan_leaver(emp, active_sessions=-2)
        with self.assertRaises(jml.JmlError):
            jml.plan_leaver(emp, owned_projects="swirl/payments-api", successor_email="lead.ops@example.eu")
        with self.assertRaises(jml.JmlError):
            jml.plan_leaver(emp, active_api_keys="key_1")


if __name__ == "__main__":
    unittest.main()
