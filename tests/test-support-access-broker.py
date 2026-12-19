#!/usr/bin/env python3
"""Tests for customer-approved support access & vendor-to-self handover engine."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import support_access_broker as sab  # noqa: E402


class SupportAccessBrokerTest(unittest.TestCase):
    def test_customer_approval_auto_expiry_vault_key_refusal_and_handover(self):
        broker = sab.SupportAccessBroker("acme-eu")
        t0 = datetime(2026, 11, 1, 9, 0, 0, tzinfo=timezone.utc)

        # Vendor cannot request Vault recovery keys
        with self.assertRaises(sab.SupportAccessAuthError):
            broker.request_session(
                vendor_engineer="eng@swirl-support.example",
                ticket_ref="ZAM-101",
                scope="vault-recovery-keys",
                now=t0,
            )

        req = broker.request_session(
            vendor_engineer="eng@swirl-support.example",
            ticket_ref="ZAM-102",
            scope="cluster-maintenance",
            ttl_minutes=60,
            now=t0,
        )
        sid = req["session_id"]

        # Cannot execute actions before customer approval
        with self.assertRaises(sab.SupportAccessAuthError):
            broker.record_action(sid, action="kubectl get pods", now=t0)

        # Vendor cannot self-approve (including mixed-case email)
        with self.assertRaises(sab.SupportAccessAuthError):
            broker.approve_session(
                sid, customer_admin="eng@swirl-support.example", approver_role="customer-admin", now=t0
            )
        with self.assertRaises(sab.SupportAccessAuthError):
            broker.approve_session(
                sid, customer_admin="ENG@Swirl-Support.Example", approver_role="customer-admin", now=t0
            )

        approved = broker.approve_session(
            sid, customer_admin="ciso@acme.example.eu", approver_role="customer-admin", now=t0
        )
        self.assertEqual(approved["status"], "active")

        act = broker.record_action(sid, action="kubectl rollout status deploy/api", now=t0 + timedelta(minutes=15))
        self.assertEqual(act["actor"], "eng@swirl-support.example")

        # Expired session automatically blocked
        with self.assertRaises(sab.SupportAccessAuthError):
            broker.record_action(sid, action="kubectl get nodes", now=t0 + timedelta(minutes=61))

        # Handover refused without verified recovery kit
        with self.assertRaises(sab.SupportAccessError):
            sab.plan_vendor_to_self_handover(
                customer_org="acme-eu",
                customer_admin="ciso@acme.example.eu",
                vendor_accounts=["vendor-support"],
                vendor_ssh_keys=["ssh-vendor-01"],
                vendor_api_keys=["key_vendor_01"],
                credentials_to_rotate=["keycloak-bootstrap", "postgres-admin"],
                recovery_kit_verified=False,
                now=t0,
            )

        handover = sab.plan_vendor_to_self_handover(
            customer_org="acme-eu",
            customer_admin="ciso@acme.example.eu",
            vendor_accounts=["vendor-support"],
            vendor_ssh_keys=["ssh-vendor-01"],
            vendor_api_keys=["key_vendor_01"],
            credentials_to_rotate=["keycloak-bootstrap", "postgres-admin"],
            recovery_kit_verified=True,
            now=t0,
        )
        self.assertEqual(handover["vendor_access_remaining"], 0)
        self.assertEqual(len(handover["handover_sha256"]), 64)
        self.assertEqual(len(handover["steps"]), 6)

        # Bool ttl_minutes and blank customer_admin/revoked_by refused
        with self.assertRaises(sab.SupportAccessError):
            broker.request_session(
                vendor_engineer="eng@swirl-support.example", ticket_ref="ZAM-103",
                scope="read-only-diagnostics", ttl_minutes=True, now=t0,
            )
        req2 = broker.request_session(
            vendor_engineer="eng@swirl-support.example", ticket_ref="ZAM-104",
            scope="read-only-diagnostics", ttl_minutes=30, now=t0,
        )
        with self.assertRaises(sab.SupportAccessAuthError):
            broker.approve_session(req2["session_id"], customer_admin="   ", approver_role="customer-admin", now=t0)
        with self.assertRaises(sab.SupportAccessError):
            broker.revoke_session(req2["session_id"], revoked_by="   ", now=t0)
        # String "false" recovery_kit_verified and bare-string account lists refused
        with self.assertRaises(sab.SupportAccessError):
            sab.plan_vendor_to_self_handover(
                customer_org="acme-eu", customer_admin="ciso@acme.example.eu",
                vendor_accounts=["v1"], vendor_ssh_keys=[], vendor_api_keys=[],
                credentials_to_rotate=[], recovery_kit_verified="false",  # type: ignore[arg-type]
            )
        with self.assertRaises(sab.SupportAccessError):
            sab.plan_vendor_to_self_handover(
                customer_org="acme-eu", customer_admin="ciso@acme.example.eu",
                vendor_accounts="vendor-support",  # type: ignore[arg-type]
                vendor_ssh_keys=[], vendor_api_keys=[], credentials_to_rotate=[],
                recovery_kit_verified=True,
            )


if __name__ == "__main__":
    unittest.main()
