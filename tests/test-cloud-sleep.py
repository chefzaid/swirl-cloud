#!/usr/bin/env python3
"""Tests for scripts/lib/cloud_sleep.py (sleeping non-prod/GPU services & capacity reclamation, TODO §56/§58)."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cloud_sleep as cs  # noqa: E402
import cozystack_driver  # noqa: E402


class CloudSleepTests(unittest.TestCase):
    def test_prod_protected_idle_preview_sleeps_reclaims_capacity_and_wakes(self):
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(Path(tmp) / "sleep.sqlite3", driver=cozystack_driver.InMemoryCozystackDriver())
            try:
                t0 = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
                prod_vm, _ = plane.create_resource(
                    org_id="acme", project_id="web", kind="vm", name="prod-api",
                    size="vm-standard-4", tags={"env": "prod"}, role="admin", now=t0,
                )
                preview_vm, _ = plane.create_resource(
                    org_id="acme", project_id="web", kind="vm", name="pr-42-preview",
                    size="vm-standard-2", spec={"gpus": 1}, tags={"env": "preview"}, role="admin", now=t0,
                )
                plane.reconcile_all(now=t0)

                # Production resource refused from sleeping unless allow_prod_sleep=True
                with self.assertRaises(cs.SleepPolicyError):
                    cs.configure_sleep_policy(plane, prod_vm["id"], idle_timeout_minutes=30, now=t0)

                # Preview resource configured with 30m idle timeout
                cs.configure_sleep_policy(plane, preview_vm["id"], idle_timeout_minutes=30, now=t0)

                # Sweep at +15m -> still awake
                s1 = cs.sweep_idle_resources(plane, now=t0 + timedelta(minutes=15))
                self.assertEqual(s1["slept_resources"], [])
                self.assertEqual(s1["freed_capacity"]["sleeping_count"], 0)

                # Sweep at +35m -> sleeps and reports exact freed vCPU/RAM/GPU!
                s2 = cs.sweep_idle_resources(plane, now=t0 + timedelta(minutes=35))
                self.assertEqual(s2["slept_resources"], [preview_vm["id"]])
                self.assertEqual(s2["freed_capacity"]["sleeping_count"], 1)
                self.assertEqual(s2["freed_capacity"]["vcpu"], 2)
                self.assertEqual(s2["freed_capacity"]["memory_mib"], 8192)
                self.assertEqual(s2["freed_capacity"]["gpus"], 1)
                self.assertEqual(plane.get_resource(preview_vm["id"])["desired_state"], "stopped")
                self.assertEqual(plane.get_resource(prod_vm["id"])["desired_state"], "running")

                # First incoming request wakes the preview and records wake latency
                woke = cs.wake_resource_on_request(
                    plane, preview_vm["id"], wake_latency_ms=2150, now=t0 + timedelta(minutes=40)
                )
                self.assertEqual(woke["wake_count"], 1)
                self.assertEqual(woke["last_wake_latency_ms"], 2150)
                self.assertEqual(plane.get_resource(preview_vm["id"])["desired_state"], "running")
                self.assertEqual(cs.freed_capacity_report(plane)["sleeping_count"], 0)
            finally:
                plane.close()

    def test_rejects_bool_bounds_enforces_token_scope_and_protects_production_env_variants(self):
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(Path(tmp) / "sleep2.sqlite3", driver=cozystack_driver.InMemoryCozystackDriver())
            try:
                t0 = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
                prod_upper, _ = plane.create_resource(
                    org_id="acme", project_id="web", kind="vm", name="prod-upper",
                    size="vm-standard-2", tags={"env": " Production "}, role="admin", now=t0,
                )
                dev_vm, _ = plane.create_resource(
                    org_id="acme", project_id="web", kind="vm", name="dev-vm",
                    size="vm-standard-2", tags={"env": "dev"}, role="admin", now=t0,
                )
                plane.reconcile_all(now=t0)

                # Case-/whitespace-variant " Production " must still be protected (including against string "false")
                with self.assertRaises(cs.SleepPolicyError):
                    cs.configure_sleep_policy(plane, prod_upper["id"], idle_timeout_minutes=30, now=t0)
                with self.assertRaises(cs.SleepPolicyError):
                    cs.configure_sleep_policy(plane, prod_upper["id"], idle_timeout_minutes=30, allow_prod_sleep="false", now=t0)

                # Bool timeout / negative wake latency rejected
                with self.assertRaises(cs.SleepPolicyError):
                    cs.configure_sleep_policy(plane, dev_vm["id"], idle_timeout_minutes=True, now=t0)
                with self.assertRaises(cs.SleepPolicyError):
                    cs.wake_resource_on_request(plane, dev_vm["id"], wake_latency_ms=False, now=t0)

                # Token scope without resource.update must be rejected
                with self.assertRaises(cp.AuthorizationError):
                    cs.configure_sleep_policy(
                        plane, dev_vm["id"], idle_timeout_minutes=30,
                        actor="readonly-ci", role="admin", allowed_actions=["resource.read"], now=t0,
                    )
            finally:
                plane.close()


if __name__ == "__main__":
    unittest.main()
