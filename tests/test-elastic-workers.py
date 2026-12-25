#!/usr/bin/env python3
"""Tests for elastic EU burst worker planner & cost showback (TODO §52)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from elastic_workers import ElasticPolicy, plan_elastic_workers  # noqa: E402


class ElasticWorkersTests(unittest.TestCase):
    def test_rejects_non_eu_provider_or_region(self) -> None:
        with self.assertRaises(ValueError):
            ElasticPolicy(provider="aws", region="us-east-1").validate()
        with self.assertRaises(ValueError):
            ElasticPolicy(provider="hetzner", region="ash").validate()

    def test_scales_out_on_ci_and_preview_pressure_within_eu_policy(self) -> None:
        policy = ElasticPolicy(provider="hetzner", region="fsn1", max_burst_workers=3)
        plan = plan_elastic_workers(
            policy=policy,
            cluster_cpu_utilization=0.91,
            cluster_memory_utilization=0.70,
            ci_queue_depth=4,
            pending_preview_pods=1,
            nodes=[{"name": "node-01", "role": "fixed", "idle_minutes": 0, "running_hours": 720, "active_workloads": 15}],
            month_to_date_burst_eur=10.0,
        )
        self.assertEqual(len(plan["actions"]), 1)
        act = plan["actions"][0]
        self.assertEqual(act["action"], "provision-eu-worker")
        self.assertEqual(act["provider"], "hetzner")
        self.assertEqual(act["region"], "fsn1")
        self.assertEqual(act["tofuModule"], "opentofu/providers/hetzner")
        self.assertIn("burst:NoSchedule", act["taint"])

    def test_drains_idle_burst_workers_and_never_touches_fixed_nodes(self) -> None:
        policy = ElasticPolicy(provider="ovhcloud", region="GRA11", idle_drain_minutes=20, hourly_rate_eur=0.055)
        plan = plan_elastic_workers(
            policy=policy,
            cluster_cpu_utilization=0.25,
            cluster_memory_utilization=0.30,
            ci_queue_depth=0,
            pending_preview_pods=0,
            nodes=[
                {"name": "fixed-01", "role": "fixed", "idle_minutes": 120, "running_hours": 100, "active_workloads": 0},
                {"name": "burst-01", "role": "burst", "idle_minutes": 25, "running_hours": 4.0, "active_workloads": 0},
            ],
            month_to_date_burst_eur=5.0,
        )
        self.assertEqual(len(plan["actions"]), 1)
        self.assertEqual(plan["actions"][0]["action"], "drain-and-destroy")
        self.assertEqual(plan["actions"][0]["node"], "burst-01")
        # Showback tracks 4.0 * 0.055 = 0.22 EUR + 5.00 MTD = 5.22 EUR
        self.assertAlmostEqual(plan["costShowback"]["activeBurstSessionEur"], 0.22, places=4)
        self.assertAlmostEqual(plan["costShowback"]["monthToDateBurstEur"], 5.22, places=4)

    def test_blocks_scale_out_when_monthly_budget_exhausted(self) -> None:
        policy = ElasticPolicy(max_monthly_burst_budget_eur=20.0, hourly_rate_eur=0.045)
        plan = plan_elastic_workers(
            policy=policy,
            cluster_cpu_utilization=0.95,
            cluster_memory_utilization=0.95,
            ci_queue_depth=6,
            pending_preview_pods=2,
            nodes=[{"name": "fixed-01", "role": "fixed", "idle_minutes": 0, "running_hours": 500, "active_workloads": 20}],
            month_to_date_burst_eur=20.0,
        )
        self.assertEqual(plan["actions"], [])
        self.assertEqual(plan["scaleBlockedReason"], "monthly_burst_budget_exhausted")

        # NaN / bool budget and rate must be rejected (preventing budget cap bypass)
        for bad_policy in (
            ElasticPolicy(max_monthly_burst_budget_eur=float("nan")),
            ElasticPolicy(hourly_rate_eur=float("nan")),
            ElasticPolicy(max_burst_workers=True),
        ):
            with self.assertRaises(ValueError):
                bad_policy.validate()

        # Accrued active burst session spend must count toward the monthly budget cap
        plan_accrued = plan_elastic_workers(
            policy=ElasticPolicy(max_monthly_burst_budget_eur=20.0, hourly_rate_eur=1.0, max_burst_workers=3),
            cluster_cpu_utilization=0.95,
            cluster_memory_utilization=0.95,
            ci_queue_depth=6,
            pending_preview_pods=2,
            nodes=[
                {"name": "fixed-01", "role": "fixed", "idle_minutes": 0, "running_hours": 500, "active_workloads": 20},
                {"name": "burst-01", "role": "burst", "idle_minutes": 0, "running_hours": 10.0, "active_workloads": 2},
            ],
            month_to_date_burst_eur=10.0,
        )
        self.assertEqual(plan_accrued["actions"], [])
        self.assertEqual(plan_accrued["scaleBlockedReason"], "monthly_burst_budget_exhausted")


if __name__ == "__main__":
    unittest.main()
