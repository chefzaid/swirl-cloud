#!/usr/bin/env python3
"""Tests for multi-service project deployment order & DAG stage planner."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import app_deployment_order as ado  # noqa: E402


class AppDeploymentOrderTest(unittest.TestCase):
    def test_orders_data_jobs_backends_frontends_and_halts_api_on_failed_migration(self):
        plan = ado.plan_deployment_waves(
            [
                {"name": "web-ui", "stage": "frontends", "depends_on": ["orders-api"]},
                {"name": "orders-api", "stage": "backends", "depends_on": ["db-migrate"]},
                {"name": "db-migrate", "stage": "jobs", "depends_on": ["postgres"]},
                {"name": "postgres", "stage": "data"},
                {"name": "valkey", "stage": "data"},
            ]
        )
        self.assertEqual(plan["start_waves"][0]["services"], ["postgres", "valkey"])
        self.assertEqual(plan["start_waves"][1]["services"], ["db-migrate"])
        self.assertEqual(plan["start_waves"][2]["services"], ["orders-api"])
        self.assertEqual(plan["start_waves"][3]["services"], ["web-ui"])
        self.assertEqual(plan["argocd_sync_waves"]["db-migrate"], "1")
        self.assertEqual(plan["stop_waves"][0]["services"], ["web-ui"])

        # Failing migration prevents backend and frontend from starting
        sim = ado.simulate_staged_deploy(plan, failing_services={"db-migrate"})
        self.assertFalse(sim["succeeded"])
        self.assertEqual(sim["failed_service"], "db-migrate")
        self.assertEqual(sim["started"], ["postgres", "valkey"])
        self.assertEqual(sim["skipped"], ["orders-api", "web-ui"])

    def test_rejects_cycles_and_stage_inversions(self):
        with self.assertRaises(ado.DeploymentOrderError):
            ado.plan_deployment_waves(
                [
                    {"name": "svc-a", "stage": "backends", "depends_on": ["svc-b"]},
                    {"name": "svc-b", "stage": "backends", "depends_on": ["svc-a"]},
                ]
            )
        with self.assertRaises(ado.DeploymentOrderError):
            ado.plan_deployment_waves(
                [
                    {"name": "postgres", "stage": "data", "depends_on": ["web-ui"]},
                    {"name": "web-ui", "stage": "frontends"},
                ]
            )


if __name__ == "__main__":
    unittest.main()
