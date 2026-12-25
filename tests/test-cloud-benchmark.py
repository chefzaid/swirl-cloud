#!/usr/bin/env python3
"""Tests for scripts/benchmark-cloud-host.py (host benchmark & auto-quarantine gate, TODO §57)."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/benchmark-cloud-host.py"
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402


class CloudBenchmarkTests(unittest.TestCase):
    def test_local_microbenchmark_runs_cleanly(self):
        proc = subprocess.run(
            [
                sys.executable, str(SCRIPT),
                "--cpu-iters", "5000", "--io-blocks", "4",
                "--min-cpu-ops", "1", "--min-iops", "1", "--max-fsync-p95-ms", "5000",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["passed"])
        self.assertGreater(report["metrics"]["cpu_ops_per_sec"], 0)
        self.assertGreater(report["metrics"]["disk_iops"], 0)

    def test_throttled_host_is_caught_and_removed_from_placement(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "cp.sqlite3"
            metrics_path = Path(tmp) / "throttled.json"
            metrics_path.write_text(
                json.dumps({
                    "cpu_ops_per_sec": 1200.0,
                    "disk_iops": 18.0,
                    "fsync_p95_ms": 420.0,
                    "cpu_steal_pct": 14.5,
                }),
                encoding="utf-8",
            )
            plane = cp.CloudControlPlane(db, driver=cozystack_driver.InMemoryCozystackDriver())
            try:
                host_bad = plane.enroll_host(
                    name="hv-throttled", region="eu-west-1", zone="a",
                    total_vcpu=32, total_memory_mib=65536, total_disk_gib=1000, role="admin",
                )
                host_good = plane.enroll_host(
                    name="hv-healthy", region="eu-west-1", zone="b",
                    total_vcpu=32, total_memory_mib=65536, total_disk_gib=1000, role="admin",
                )
            finally:
                plane.close()

            proc = subprocess.run(
                [
                    sys.executable, str(SCRIPT),
                    "--metrics-json", str(metrics_path),
                    "--db", str(db),
                    "--host-id", host_bad["id"],
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertFalse(report["passed"])
            self.assertEqual(len(report["violations"]), 4)
            self.assertEqual(report["quarantine"]["new_status"], "maintenance")

            # Verify new VM placement skips the quarantined throttled host and lands on hv-healthy!
            plane2 = cp.CloudControlPlane(db, driver=cozystack_driver.InMemoryCozystackDriver())
            try:
                vm, _ = plane2.create_resource(
                    org_id="acme", project_id="prod", kind="vm", name="placed-vm", size="vm-standard-2", role="admin"
                )
                self.assertEqual(vm["host_id"], host_good["id"])
                events = plane2.list_audit_events("platform", "platform", limit=10)
                self.assertTrue(any(e["action"] == "host.benchmark_quarantine" for e in events))
            finally:
                plane2.close()

    def test_rejects_nan_and_boolean_metrics_to_prevent_quarantine_bypass(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("bench_mod", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for bad in (
            {"cpu_ops_per_sec": float("nan"), "disk_iops": 100.0, "fsync_p95_ms": 1.0, "cpu_steal_pct": 0.0},
            {"cpu_ops_per_sec": True, "disk_iops": 100.0, "fsync_p95_ms": 1.0, "cpu_steal_pct": 0.0},
            {"cpu_ops_per_sec": 10000.0, "disk_iops": 100.0, "fsync_p95_ms": float("inf"), "cpu_steal_pct": 0.0},
        ):
            with self.assertRaises(ValueError):
                mod.evaluate_benchmark(bad)

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            outside = td / "outside.json"
            outside.write_text("keep", encoding="utf-8")
            link = td / "report.json"
            link.symlink_to(outside)
            metrics_path = td / "ok.json"
            metrics_path.write_text(json.dumps({
                "cpu_ops_per_sec": 10000.0, "disk_iops": 100.0, "fsync_p95_ms": 5.0, "cpu_steal_pct": 0.0,
            }), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--metrics-json", str(metrics_path), "--output", str(link)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(outside.read_text(encoding="utf-8"), "keep")


if __name__ == "__main__":
    unittest.main()
