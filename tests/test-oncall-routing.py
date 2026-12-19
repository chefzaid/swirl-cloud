#!/usr/bin/env python3
"""Tests for On-Call Alertmanager escalation routing and paging drill evaluation (TODO §38)."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import oncall_routing as oc  # noqa: E402


class OnCallRoutingTests(unittest.TestCase):
    def test_compiles_two_tier_alertmanager_escalation_with_business_hours_muting(self):
        cfg = oc.compile_alertmanager_oncall(
            primary_name="alice-oncall",
            primary_webhook_url="https://pager.eu.example/hooks/primary",
            secondary_name="eu-partner-noc",
            secondary_webhook_url="https://noc.partner.example/hooks/escalate",
            warning_email="ops@example.internal",
            escalation_delay_minutes=15,
        )
        routes = cfg["route"]["routes"]
        self.assertEqual(routes[0]["receiver"], "oncall-primary")
        self.assertTrue(routes[0]["continue"])
        self.assertEqual(routes[1]["receiver"], "oncall-secondary-escalation")
        self.assertEqual(routes[1]["group_wait"], "15m")
        self.assertEqual(routes[2]["mute_time_intervals"], ["outside-business-hours"])

        # Credentials loaded from mounted Vault secret files, never inline URLs
        for rec in cfg["receivers"][:2]:
            hc = rec["webhook_configs"][0]["http_config"]
            self.assertIn("bearer_token_file", hc)

        self.assertTrue((ROOT / "docs/guides/on-call.md").is_file())

    def test_refuses_single_person_escalation_or_insecure_webhook_and_evaluates_drills(self):
        with self.assertRaises(oc.OnCallRoutingError):
            oc.compile_alertmanager_oncall(
                primary_name="alice",
                primary_webhook_url="https://pager.eu.example/a",
                secondary_name="Alice",
                secondary_webhook_url="https://pager.eu.example/b",
                warning_email="ops@example.internal",
            )
        with self.assertRaises(oc.OnCallRoutingError):
            oc.compile_alertmanager_oncall(
                primary_name="alice",
                primary_webhook_url="http://insecure.example/a",
                secondary_name="bob",
                secondary_webhook_url="https://pager.eu.example/b",
                warning_email="ops@example.internal",
            )
        for bad_url in (
            "https://169.254.169.254/hook",
            "https://alertmanager.infra.svc.cluster.local/hook",
            "https://127.0.0.1/hook",
        ):
            with self.assertRaises(oc.OnCallRoutingError):
                oc.compile_alertmanager_oncall(
                    primary_name="alice",
                    primary_webhook_url=bad_url,
                    secondary_name="bob",
                    secondary_webhook_url="https://pager.eu.example/b",
                    warning_email="ops@example.internal",
                )

        ok = oc.evaluate_paging_drill(
            fired_at="2026-12-13T21:00:00Z",
            acked_at="2026-12-13T21:06:30Z",
            acked_by="alice-oncall",
            escalated=False,
            sla_seconds=900,
        )
        self.assertTrue(ok["passed"])
        self.assertEqual(ok["ack_seconds"], 390.0)

        late = oc.evaluate_paging_drill(
            fired_at="2026-12-13T21:00:00Z",
            acked_at="2026-12-13T21:25:00Z",
            acked_by="eu-partner-noc",
            escalated=True,
            sla_seconds=900,
        )
        self.assertFalse(late["passed"])

        # Invalid email with CRLF/whitespace, unknown timezone, and boolean SLA refused
        with self.assertRaises(oc.OnCallRoutingError):
            oc.compile_alertmanager_oncall(
                primary_name="alice", primary_webhook_url="https://pager.eu.example/a",
                secondary_name="bob", secondary_webhook_url="https://pager.eu.example/b",
                warning_email="ops@example.eu\r\nBcc: attacker@evil.example",
            )
        with self.assertRaises(oc.OnCallRoutingError):
            oc.compile_alertmanager_oncall(
                primary_name="alice", primary_webhook_url="https://pager.eu.example/a",
                secondary_name="bob", secondary_webhook_url="https://pager.eu.example/b",
                warning_email="ops@example.eu", timezone_name="Mars/Olympus",
            )
        with self.assertRaises(oc.OnCallRoutingError):
            oc.evaluate_paging_drill(
                fired_at="2026-12-13T21:00:00Z", acked_at="2026-12-13T21:01:00Z",
                acked_by="alice", sla_seconds=True,
            )
        padded = oc.compile_alertmanager_oncall(
            primary_name="alice", primary_webhook_url="https://pager.eu.example/a",
            secondary_name="bob", secondary_webhook_url="https://pager.eu.example/b",
            warning_email=" ops@example.eu ", timezone_name=" Europe/Paris ",
        )
        self.assertEqual(padded["metadata"]["timezone"], "Europe/Paris")
        self.assertEqual(padded["time_intervals"][0]["time_intervals"][0]["location"], "Europe/Paris")


if __name__ == "__main__":
    unittest.main()
