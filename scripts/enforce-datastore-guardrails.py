#!/usr/bin/env python3
"""Audit or enforce shared Kafka retention ceilings and Redis per-environment memory budgets (TODO §49).

Usage:
  scripts/enforce-datastore-guardrails.py --audit [--json] [--metrics-out /path/to/guardrails.prom]
  scripts/enforce-datastore-guardrails.py --enforce-kafka-retention [--json]
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

_LIB_DIR = str(Path(__file__).resolve().parent / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

import datastore_guardrails as dg  # noqa: E402


def _write_atomic_text(path: Path, text: str) -> None:
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError(f"Refusing to write guardrail metrics through symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.chmod(tmp_path, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _kubectl_exec(pod: str, container: str | None, cmd: list[str]) -> str:
    full = ["kubectl", "--request-timeout=30s", "-n", "infra", "exec", pod]
    if container:
        full += ["-c", container]
    full += ["--", *cmd]
    proc = subprocess.run(full, capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}")
    return proc.stdout


def parse_kafka_configs_describe(output: str) -> dict[str, dict]:
    """Parse `kafka-configs --describe --entity-type topics --all` output."""
    result: dict[str, dict] = {}
    current = None
    for raw in output.splitlines():
        line = raw.strip()
        m = re.match(r"All configs for topic\s+([^\s]+)\s+are:", line) or re.match(
            r"Dynamic configs for topic\s+([^\s]+)\s+are:", line
        )
        if m:
            current = m.group(1)
            result.setdefault(current, {})
            continue
        if current and "=" in line:
            kv = line.split("=", 1)
            key = kv[0].strip()
            val = kv[1].split()[0].strip().rstrip(",")
            if key in ("retention.ms", "retention.bytes"):
                result[current][key] = val
    return result


def collect_live_kafka_topics() -> dict[str, dict]:
    probe = subprocess.run(
        ["kubectl", "--request-timeout=30s", "-n", "infra", "get", "pod", "kafka-0", "--ignore-not-found", "-o", "name"],
        capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL, timeout=45,
    )
    if probe.returncode == 0 and not probe.stdout.strip():
        return {}
    topics_out = _kubectl_exec(
        "kafka-0", None, ["/opt/kafka/bin/kafka-topics.sh", "--bootstrap-server", "localhost:9092", "--list"]
    )
    topics = [t.strip() for t in topics_out.splitlines() if dg.parse_kafka_topic_prefix(t.strip())]
    configs = {t: {} for t in topics}
    if not topics:
        return configs
    desc = _kubectl_exec(
        "kafka-0",
        None,
        ["/opt/kafka/bin/kafka-configs.sh", "--bootstrap-server", "localhost:9092", "--describe", "--entity-type", "topics", "--all"],
    )
    parsed = parse_kafka_configs_describe(desc)
    for t in topics:
        configs[t] = parsed.get(t, {})
    return configs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit", action="store_true", help="Audit Kafka topic retention ceilings (read-only)")
    parser.add_argument(
        "--enforce-kafka-retention",
        action="store_true",
        help="Apply retention.ms and retention.bytes ceilings on managed Kafka topics exceeding limits",
    )
    parser.add_argument("--metrics-out", help="Write Prometheus textfile metrics to this path")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if not args.audit and not args.enforce_kafka_retention:
        args.audit = True

    try:
        topics = collect_live_kafka_topics()
        kafka_plan = dg.plan_kafka_retention_enforcement(topics)

        applied = []
        if args.enforce_kafka_retention:
            for action in kafka_plan["actions"]:
                _kubectl_exec("kafka-0", None, action["command"])
                applied.append(action["topic"])

        if args.metrics_out:
            _write_atomic_text(Path(args.metrics_out), dg.render_guardrail_metrics(kafka_audit=kafka_plan))
    except (RuntimeError, ValueError, OSError, dg.GuardrailError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    summary = {"kafka": kafka_plan, "applied_topics": applied}
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(
            f"Kafka guardrails: checked={kafka_plan['checked_topics']} "
            f"exceeded={kafka_plan['exceeded_topics']} applied={len(applied)}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
