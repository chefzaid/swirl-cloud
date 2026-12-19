#!/usr/bin/env python3
"""Tests for dead man's switch (`Watchdog`) route compiler & heartbeat monitor (TODO §46)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from watchdog_heartbeat import WatchdogHeartbeatState, render_watchdog_config  # noqa: E402


class WatchdogHeartbeatTests(unittest.TestCase):
    def test_enforces_https_and_eu_receiver(self) -> None:
        with self.assertRaises(ValueError):
            render_watchdog_config(receiver_url="http://watch.example.eu/hb", receiver_country="FR")
        with self.assertRaises(ValueError):
            render_watchdog_config(receiver_url="https://watch.example.com/hb", receiver_country="US")
        for bad_url in (
            "https://user:pass@watch.example.eu/hb",
            "https://127.0.0.1/hb",
            "https://169.254.169.254/hb",
            "https://prometheus.infra.svc.cluster.local/hb",
        ):
            with self.assertRaises(ValueError):
                render_watchdog_config(receiver_url=bad_url, receiver_country="FR")

    def test_renders_isolated_watchdog_route_and_rule(self) -> None:
        cfg = render_watchdog_config(receiver_url="https://watch.example.eu/hb", receiver_country="FR")
        self.assertEqual(cfg["prometheusRule"]["alert"], "Watchdog")
        self.assertEqual(cfg["prometheusRule"]["expr"], "vector(1)")
        self.assertFalse(cfg["alertmanagerRoute"]["continue"])
        self.assertEqual(cfg["alertmanagerRoute"]["receiver"], "watchdog-heartbeat")

    def test_outage_after_15m_silence_and_single_recovery_email(self) -> None:
        state = WatchdogHeartbeatState(max_silence_seconds=900)
        self.assertEqual(state.record_heartbeat(1000.0)["event"], "heartbeat-ok")
        self.assertEqual(state.check(1500.0)["event"], "healthy")
        # 15m (900s) silence triggers exactly one outage email
        self.assertEqual(state.check(1900.0)["event"], "outage-email")
        self.assertEqual(state.check(2000.0)["event"], "outage-ongoing")
        # Resumed heartbeat triggers exactly one recovery email
        self.assertEqual(state.record_heartbeat(2100.0)["event"], "recovery-email")
        self.assertEqual(state.record_heartbeat(2400.0)["event"], "heartbeat-ok")
        # NaN/bool timestamps and malformed repeat_interval refused
        with self.assertRaises(ValueError):
            state.check(float("nan"))
        with self.assertRaises(ValueError):
            state.record_heartbeat(True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            render_watchdog_config(receiver_url="https://watch.example.eu/hb", receiver_country="FR", repeat_interval="5m\nevil")


if __name__ == "__main__":
    unittest.main()
