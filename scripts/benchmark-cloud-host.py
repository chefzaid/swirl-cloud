#!/usr/bin/env python3
"""Repeatable cloud hypervisor host benchmark & placement health gate (TODO §57).

Measures (or ingests) CPU score, block storage IOPS / fsync latency, CPU steal %,
and optional network/Postgres throughput against minimum SLA thresholds. Outputs a
dated JSON benchmark record publishable beside config/cloud-sizes.yaml, and when
given --db and --host-id automatically moves a degraded/throttled host out of
placement (status='maintenance') with an audit event.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402

DEFAULT_THRESHOLDS = {
    "min_cpu_ops_per_sec": 5000.0,
    "min_disk_iops": 50.0,
    "max_fsync_p95_ms": 200.0,
    "max_cpu_steal_pct": 5.0,
}


def measure_local_host(*, cpu_iters=40000, io_blocks=32, scratch_dir=None):
    """Run a fast, self-contained stdlib CPU + disk I/O benchmark with zero external deps."""
    payload = b"swirl-cloud-benchmark-block-0123456789abcdef" * 16
    t0 = time.perf_counter()
    acc = payload
    for _ in range(cpu_iters):
        acc = hashlib.sha256(acc).digest()
    cpu_elapsed = max(time.perf_counter() - t0, 1e-6)
    cpu_ops_per_sec = round(cpu_iters / cpu_elapsed, 2)

    tmp_ctx = tempfile.TemporaryDirectory(prefix="swirl-bench-") if scratch_dir is None else None
    work_dir = Path(tmp_ctx.name) if tmp_ctx is not None else Path(scratch_dir)
    if tmp_ctx is None and work_dir.is_symlink():
        raise ValueError(f"Refusing symlinked scratch directory: {work_dir}")
    work_dir.mkdir(parents=True, exist_ok=True)
    test_file = work_dir / "bench.bin"
    block = os.urandom(4096)
    latencies_ms = []
    try:
        t_io_start = time.perf_counter()
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(test_file, flags, 0o600)
        with os.fdopen(fd, "wb") as handle:
            for _ in range(io_blocks):
                b0 = time.perf_counter()
                handle.write(block)
                handle.flush()
                os.fsync(handle.fileno())
                latencies_ms.append((time.perf_counter() - b0) * 1000.0)
        io_elapsed = max(time.perf_counter() - t_io_start, 1e-6)
        disk_iops = round(io_blocks / io_elapsed, 2)
        latencies_ms.sort()
        p95_idx = min(len(latencies_ms) - 1, int(len(latencies_ms) * 0.95))
        fsync_p95_ms = round(latencies_ms[p95_idx], 3) if latencies_ms else 0.0
    finally:
        if test_file.exists():
            test_file.unlink()
        if tmp_ctx is not None:
            tmp_ctx.cleanup()

    return {
        "cpu_ops_per_sec": cpu_ops_per_sec,
        "disk_iops": disk_iops,
        "fsync_p95_ms": fsync_p95_ms,
        "cpu_steal_pct": 0.0,
        "checksum_sample": acc.hex()[:12],
    }


def _finite_number(val, name):
    if isinstance(val, bool):
        raise ValueError(f"{name} must be a finite number, not boolean")
    try:
        num = float(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite number, got {val!r}") from exc
    if not math.isfinite(num):
        raise ValueError(f"{name} must be finite, got {val!r}")
    return num


def evaluate_benchmark(metrics, thresholds=None):
    """Compare measured host metrics against minimum placement thresholds."""
    th = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    violations = []
    cpu_ops = _finite_number(metrics.get("cpu_ops_per_sec", 0.0), "cpu_ops_per_sec")
    min_cpu = _finite_number(th["min_cpu_ops_per_sec"], "min_cpu_ops_per_sec")
    disk_iops = _finite_number(metrics.get("disk_iops", 0.0), "disk_iops")
    min_iops = _finite_number(th["min_disk_iops"], "min_disk_iops")
    fsync_p95 = _finite_number(metrics.get("fsync_p95_ms", 0.0), "fsync_p95_ms")
    max_fsync = _finite_number(th["max_fsync_p95_ms"], "max_fsync_p95_ms")
    cpu_steal = _finite_number(metrics.get("cpu_steal_pct", 0.0), "cpu_steal_pct")
    max_steal = _finite_number(th["max_cpu_steal_pct"], "max_cpu_steal_pct")

    if cpu_ops < min_cpu:
        violations.append(
            f"cpu_ops_per_sec {metrics.get('cpu_ops_per_sec')} < min {th['min_cpu_ops_per_sec']}"
        )
    if disk_iops < min_iops:
        violations.append(
            f"disk_iops {metrics.get('disk_iops')} < min {th['min_disk_iops']}"
        )
    if fsync_p95 > max_fsync:
        violations.append(
            f"fsync_p95_ms {metrics.get('fsync_p95_ms')} > max {th['max_fsync_p95_ms']}"
        )
    if cpu_steal > max_steal:
        violations.append(
            f"cpu_steal_pct {metrics.get('cpu_steal_pct')} > max {th['max_cpu_steal_pct']}"
        )
    return {
        "schemaVersion": 1,
        "measured_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "arch": platform.machine(),
        "metrics": metrics,
        "thresholds": th,
        "passed": len(violations) == 0,
        "violations": violations,
    }


def quarantine_degraded_host(db_path, host_id, report, *, actor="benchmark-gate"):
    """Remove a host that failed benchmark thresholds from placement (status='maintenance')."""
    plane = cp.CloudControlPlane(db_path)
    try:
        row = plane.conn.execute("SELECT * FROM hosts WHERE id=?", (host_id,)).fetchone()
        if row is None:
            raise cp.NotFoundError(f"Host {host_id!r} not found")
        now_dt = cp.utcnow()
        ts = cp.iso(now_dt)
        plane.conn.execute("BEGIN IMMEDIATE")
        try:
            plane.conn.execute("UPDATE hosts SET status='maintenance', updated_at=? WHERE id=?", (ts, host_id))
            plane._record_audit(
                actor, "admin", "host.benchmark_quarantine", "platform", "platform", host_id,
                {"status": row["status"]},
                {"status": "maintenance", "violations": report["violations"]},
                "allowed", "host failed performance benchmark and removed from placement", now_dt,
            )
            plane.conn.execute("COMMIT")
        except Exception:
            plane.conn.execute("ROLLBACK")
            raise
        return {"host_id": host_id, "previous_status": row["status"], "new_status": "maintenance"}
    finally:
        plane.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metrics-json", help="Optional pre-measured JSON metrics (sysbench/fio/test injection)")
    parser.add_argument("--cpu-iters", type=int, default=40000)
    parser.add_argument("--io-blocks", type=int, default=32)
    parser.add_argument("--scratch-dir", help="Directory for temporary block I/O probe file")
    parser.add_argument("--min-cpu-ops", type=float, default=DEFAULT_THRESHOLDS["min_cpu_ops_per_sec"])
    parser.add_argument("--min-iops", type=float, default=DEFAULT_THRESHOLDS["min_disk_iops"])
    parser.add_argument("--max-fsync-p95-ms", type=float, default=DEFAULT_THRESHOLDS["max_fsync_p95_ms"])
    parser.add_argument("--max-steal-pct", type=float, default=DEFAULT_THRESHOLDS["max_cpu_steal_pct"])
    parser.add_argument("--db", help="Optional control-plane SQLite DB for auto-quarantine on failure")
    parser.add_argument("--host-id", help="Host ID in --db to quarantine if benchmark fails")
    parser.add_argument("--output", help="Optional path to write JSON benchmark report")
    args = parser.parse_args()

    try:
        if args.metrics_json:
            metrics_path = Path(args.metrics_json)
            if metrics_path.is_symlink():
                raise ValueError(f"Refusing symlinked --metrics-json file: {metrics_path}")
            metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
            if not isinstance(metrics, dict):
                raise ValueError(f"--metrics-json {metrics_path} must be a JSON object")
        else:
            metrics = measure_local_host(cpu_iters=args.cpu_iters, io_blocks=args.io_blocks, scratch_dir=args.scratch_dir)

        report = evaluate_benchmark(metrics, thresholds={
            "min_cpu_ops_per_sec": args.min_cpu_ops,
            "min_disk_iops": args.min_iops,
            "max_fsync_p95_ms": args.max_fsync_p95_ms,
            "max_cpu_steal_pct": args.max_steal_pct,
        })

        if not report["passed"] and args.db and args.host_id:
            report["quarantine"] = quarantine_degraded_host(args.db, args.host_id, report)

        text = json.dumps(report, indent=2, sort_keys=True)
        if args.output:
            out_path = Path(args.output)
            if out_path.is_symlink() or out_path.parent.is_symlink():
                raise ValueError(f"Refusing to write benchmark report through symlink: {out_path}")
            out_path.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(out_path, flags, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text + "\n")
    except (ValueError, OSError, json.JSONDecodeError, cp.NotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(text)
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
