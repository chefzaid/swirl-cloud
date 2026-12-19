#!/usr/bin/env python3
"""Tests for swirl shell / port-forward / logs session & JIT grant broker."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import app_exec_broker as aeb  # noqa: E402


class AppExecBrokerTest(unittest.TestCase):
    def test_developer_shell_allowed_in_int_refused_in_prod_without_jit_and_audited(self):
        broker = aeb.AppExecBroker()
        t0 = datetime(2026, 10, 1, 14, 0, 0, tzinfo=timezone.utc)

        # Allowed in int
        s1 = broker.start_session(
            actor="alice.dev", role="developer", caller_projects={"orders"},
            project="orders", env="int", action="shell", target="orders-api-0", now=t0,
        )
        ended = broker.end_session(s1["session_id"], now=t0 + timedelta(minutes=5))
        self.assertEqual(ended["duration_seconds"], 300)

        # Refused in prod without JIT grant
        with self.assertRaises(aeb.ExecBrokerAuthError):
            broker.start_session(
                actor="alice.dev", role="developer", caller_projects={"orders"},
                project="orders", env="prod", action="shell", target="orders-api-0", now=t0,
            )

        # Mixed-case self-approval of prod JIT grant must be refused
        with self.assertRaises(aeb.ExecBrokerAuthError):
            aeb.issue_prod_jit_grant(
                grantee="alice.dev", approver="Alice.Dev", project="orders",
                reason="Attempt self-approve", ttl_minutes=15, now=t0,
            )

        # Approved JIT grant admits prod shell while valid, then refuses once expired
        grant = aeb.issue_prod_jit_grant(
            grantee="alice.dev", approver="lead.ops", project="orders",
            reason="Inspect stuck payment worker INC-501", ttl_minutes=30, now=t0,
        )
        s2 = broker.start_session(
            actor="alice.dev", role="developer", caller_projects={"orders"},
            project="orders", env="prod", action="shell", target="orders-api-0",
            jit_grant=grant, now=t0 + timedelta(minutes=10),
        )
        self.assertEqual(s2["status"], "active")

        with self.assertRaises(aeb.ExecBrokerAuthError):
            broker.start_session(
                actor="alice.dev", role="developer", caller_projects={"orders"},
                project="orders", env="prod", action="shell", target="orders-api-0",
                jit_grant=grant, now=t0 + timedelta(minutes=31),
            )

        # Database port-forward refuses shared app credentials (including case/whitespace variations)
        with self.assertRaises(aeb.ExecBrokerAuthError):
            broker.start_session(
                actor="alice.dev", role="developer", caller_projects={"orders"},
                project="orders", env="uat", action="port-forward", target="pg-orders",
                target_kind=" Database ", personal_ephemeral_login=False, now=t0,
            )

        # Forged JIT grant with blank approver, future issued_at, or bool ttl_minutes must be refused
        forged_blank_approver = dict(grant, approver="   ")
        with self.assertRaises(aeb.ExecBrokerAuthError):
            broker.start_session(
                actor="alice.dev", role="developer", caller_projects={"orders"},
                project="orders", env="prod", action="shell", target="orders-api-0",
                jit_grant=forged_blank_approver, now=t0 + timedelta(minutes=10),
            )
        with self.assertRaises(aeb.ExecBrokerAuthError):
            broker.start_session(
                actor="alice.dev", role="developer", caller_projects={"orders"},
                project="orders", env="prod", action="shell", target="orders-api-0",
                jit_grant=grant, now=t0 - timedelta(minutes=5),
            )
        with self.assertRaises(aeb.ExecBrokerError):
            aeb.issue_prod_jit_grant(
                grantee="alice.dev", approver="lead.ops", project="orders",
                reason="Bool TTL", ttl_minutes=True, now=t0,
            )
        with self.assertRaises(aeb.ExecBrokerAuthError):
            broker.start_session(
                actor="alice.dev", role="developer", caller_projects="orders",  # type: ignore[arg-type]
                project="o", env="int", action="shell", target="pod-0", now=t0,
            )

        # Both allowed and refused attempts name alice.dev in the audit trail
        self.assertTrue(all(e["actor"] == "alice.dev" for e in broker.audit_log))
        self.assertTrue(any(e["env"] == "prod" and not e["allowed"] for e in broker.audit_log))
        self.assertTrue(any(e["env"] == "int" and e["allowed"] for e in broker.audit_log))


if __name__ == "__main__":
    unittest.main()
