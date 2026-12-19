#!/usr/bin/env python3
"""Tests for office-hours non-production scaling scheduler."""

from datetime import datetime, timezone
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import office_hours as oh  # noqa: E402


class OfficeHoursTest(unittest.TestCase):
    def test_scales_non_prod_outside_paris_office_hours_and_protects_prod(self):
        sched = oh.define_schedule(
            name="paris-business",
            timezone_name="Europe/Paris",
            weekdays=(0, 1, 2, 3, 4),
            start_hour=8,
            end_hour=19,
            holidays=["2026-07-14"],
        )
        workloads = [
            {"name": "api-prod", "env": "prod", "base_replicas": 3, "vcpu_per_replica": 1.0, "memory_mib_per_replica": 2048},
            {"name": "api-uat", "env": "uat", "base_replicas": 2, "vcpu_per_replica": 1.0, "memory_mib_per_replica": 2048},
            {
                "name": "pr-42",
                "env": "preview",
                "base_replicas": 1,
                "vcpu_per_replica": 0.5,
                "memory_mib_per_replica": 1024,
                "wake_override_until": "2026-07-13T22:00:00Z",
            },
        ]

        # Monday 2026-07-13 10:00 UTC = 12:00 CEST (inside office hours)
        midday = datetime(2026, 7, 13, 10, 0, tzinfo=timezone.utc)
        d_day = oh.evaluate_workload_scaling(workloads, sched, at_utc=midday)
        self.assertEqual([d["target_replicas"] for d in d_day], [3, 2, 1])

        # Monday 2026-07-13 20:00 UTC = 22:00 CEST (outside office hours, pr-42 wake override active!)
        evening = datetime(2026, 7, 13, 20, 0, tzinfo=timezone.utc)
        d_eve = oh.evaluate_workload_scaling(workloads, sched, at_utc=evening)
        self.assertEqual(d_eve[0]["target_replicas"], 3)  # prod protected
        self.assertEqual(d_eve[0]["action"], "keep_prod_running")
        self.assertEqual(d_eve[1]["target_replicas"], 0)  # uat scaled to zero
        self.assertEqual(d_eve[2]["target_replicas"], 1)  # preview wake override active
        self.assertEqual(d_eve[2]["action"], "wake_override")

        # Bastille Day 2026-07-14 10:00 UTC -> holiday -> non-prod scaled to zero
        holiday = datetime(2026, 7, 14, 10, 0, tzinfo=timezone.utc)
        d_hol = oh.evaluate_workload_scaling(workloads, sched, at_utc=holiday)
        self.assertEqual([d["target_replicas"] for d in d_hol], [3, 0, 0])

        cap = oh.estimate_monthly_reclaimed_capacity(workloads, sched)
        self.assertEqual(cap["eligible_workloads"], 2)
        self.assertEqual(cap["peak_reclaimed_vcpu"], 2.5)
        self.assertEqual(cap["peak_reclaimed_memory_gib"], 5.0)
        self.assertGreater(cap["off_hours_ratio"], 0.65)

    def test_protects_production_alias_and_rejects_bool_schedule_parameters(self):
        with self.assertRaises(oh.OfficeHoursError):
            oh.define_schedule(name="bad-bool-start", start_hour=False, end_hour=18)
        with self.assertRaises(oh.OfficeHoursError):
            oh.define_schedule(name="bad-bool-day", weekdays=(True, 1, 2))

        sched = oh.define_schedule(name="paris", timezone_name="Europe/Paris", start_hour=8, end_hour=19)
        workloads = [
            {"name": "core-prod", "env": " Production ", "base_replicas": 4, "vcpu_per_replica": 2.0, "memory_mib_per_replica": 4096},
            {"name": "core-dev", "env": "dev", "base_replicas": 1, "vcpu_per_replica": 1.0, "memory_mib_per_replica": 1024},
        ]
        evening = datetime(2026, 7, 13, 21, 0, tzinfo=timezone.utc)
        decisions = oh.evaluate_workload_scaling(workloads, sched, at_utc=evening)
        self.assertEqual(decisions[0]["target_replicas"], 4)
        self.assertEqual(decisions[0]["action"], "keep_prod_running")
        self.assertEqual(decisions[1]["target_replicas"], 0)
        cap = oh.estimate_monthly_reclaimed_capacity(workloads, sched)
        self.assertEqual(cap["eligible_workloads"], 1)
        self.assertEqual(cap["peak_reclaimed_vcpu"], 1.0)
        # String "false" allow_prod_scale_down must NOT scale prod to zero; bare-string holidays refused
        str_false_dec = oh.evaluate_workload_scaling(
            workloads, sched, at_utc=evening, allow_prod_scale_down="false"  # type: ignore[arg-type]
        )
        self.assertEqual(str_false_dec[0]["target_replicas"], 4)
        self.assertEqual(str_false_dec[0]["action"], "keep_prod_running")
        with self.assertRaises(oh.OfficeHoursError):
            oh.define_schedule(name="bad-hol", holidays="2026-07-14")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
