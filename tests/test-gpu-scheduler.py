#!/usr/bin/env python3
"""Tests for shared & sleeping GPU endpoints, priority queueing, and multi-project showback (TODO §58)."""

from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import gpu_scheduler as gs  # noqa: E402


class SharedGpuSchedulerTests(unittest.TestCase):
    def test_three_models_share_one_gpu_and_split_cost_across_two_projects(self) -> None:
        pool = gs.SharedGpuPool(
            gpu_id="gpu-eu-01", gpu_model="NVIDIA L40S 48GB",
            vram_mib=49152, hourly_cost_eur=1.20, max_slices=4,
        )
        # 3 models across 2 projects (12 GiB + 12 GiB + 16 GiB = 40 GiB <= 48 GiB)
        pool.register_endpoint(gs.GpuModelEndpoint("ep-1", "acme", "proj-a", "mistral-7b-q4", 12288, priority=80))
        pool.register_endpoint(gs.GpuModelEndpoint("ep-2", "acme", "proj-a", "bge-m3-embed", 12288, priority=60))
        pool.register_endpoint(gs.GpuModelEndpoint("ep-3", "acme", "proj-b", "qwen-14b-q4", 16384, priority=70))
        # 4th large model (24 GiB) cannot fit simultaneously while all 3 are active -> queued cleanly
        pool.register_endpoint(gs.GpuModelEndpoint("ep-4", "acme", "proj-b", "llama-32b-q4", 24576, priority=90))

        t = 1000.0
        r1 = pool.invoke("ep-1", now=t, duration_seconds=60.0)
        r2 = pool.invoke("ep-2", now=t + 1.0, duration_seconds=60.0)
        r3 = pool.invoke("ep-3", now=t + 2.0, duration_seconds=120.0)
        self.assertEqual(r1["status"], "served")
        self.assertGreater(r1["cold_start_ms"], 0)
        self.assertEqual(r3["loaded_models_on_gpu"], 3)

        # 4th model queues by priority instead of failing
        q4 = pool.invoke("ep-4", now=t + 3.0, duration_seconds=30.0)
        self.assertEqual(q4["status"], "queued")
        self.assertEqual(q4["queue_position"], 1)

        # After idle timeout, ep-1/ep-2/ep-3 unload cleanly and ep-4 wakes & loads
        unloaded = pool.sweep_idle(now=t + 2000.0)
        self.assertEqual(len(unloaded), 3)
        self.assertEqual(pool.used_vram_mib(), 0)

        r4 = pool.invoke("ep-4", now=t + 2001.0, duration_seconds=30.0)
        self.assertEqual(r4["status"], "served")

        # Showback splits exact EUR cost across proj-a and proj-b summing to total GPU cost
        sb = pool.showback_report(total_period_hours=10.0)
        self.assertEqual(sb["total_gpu_cost_eur"], 12.0)
        self.assertEqual(set(sb["projects"]), {"proj-a", "proj-b"})
        self.assertAlmostEqual(
            sb["projects"]["proj-a"]["allocated_cost_eur"] + sb["projects"]["proj-b"]["allocated_cost_eur"],
            12.0,
            places=2,
        )

    def test_oversized_model_refused(self) -> None:
        pool = gs.SharedGpuPool("gpu-small", "L4 24GB", vram_mib=24576, hourly_cost_eur=0.60)
        with self.assertRaises(gs.GpuCapacityError):
            pool.register_endpoint(gs.GpuModelEndpoint("ep-huge", "acme", "p", "huge-70b", 40960))
        with self.assertRaises(gs.GpuCapacityError):
            pool.register_endpoint(gs.GpuModelEndpoint("ep-bool", "acme", "p", "bad", True))
        pool.register_endpoint(gs.GpuModelEndpoint("ep-ok", "acme", "p", "ok", 4096))
        with self.assertRaises(gs.GpuCapacityError):
            pool.invoke("ep-ok", now=100.0, duration_seconds=float("nan"))
        with self.assertRaises(gs.GpuCapacityError):
            pool.showback_report(total_period_hours=-1.0)
        # Zero-duration usage must not allocate 100% of total GPU cost to the last project
        pool.invoke("ep-ok", now=100.0, duration_seconds=0.0)
        zero_sb = pool.showback_report(total_period_hours=2.0)
        self.assertEqual(zero_sb["projects"]["p"]["allocated_cost_eur"], 0.0)
        with self.assertRaises(gs.GpuCapacityError):
            gs.SharedGpuPool("bad", "L4", vram_mib=0, hourly_cost_eur=0.6)


if __name__ == "__main__":
    unittest.main()
