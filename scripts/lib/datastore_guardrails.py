#!/usr/bin/env python3
"""Shared Kafka retention ceilings and Redis per-environment memory guardrails (TODO §49).

Kafka has no per-user retention limit and the shared Redis instance has no
per-ACL-user maxmemory setting. This module evaluates and enforces environment
ceilings by naming convention:
  - Kafka topics: <application>.<environment>.<topic>
  - Redis keys:   <application>:<environment>:<key>
"""

from __future__ import annotations

import math
import re

MIB = 1024 * 1024
GIB = 1024 * MIB
HOUR_MS = 3_600_000
DAY_MS = 24 * HOUR_MS

KAFKA_TOPIC_RE = re.compile(r"^([a-z0-9-]+)\.([a-z0-9-]+)\.(.+)\Z")
REDIS_KEY_RE = re.compile(r"^([a-z0-9-]+):([a-z0-9-]+):(.+)\Z")

KAFKA_RETENTION_CEILINGS = {
    "int": {"retention_ms": 1 * DAY_MS, "retention_bytes": 512 * MIB},
    "dev": {"retention_ms": 1 * DAY_MS, "retention_bytes": 512 * MIB},
    "qa": {"retention_ms": 2 * DAY_MS, "retention_bytes": 1 * GIB},
    "uat": {"retention_ms": 3 * DAY_MS, "retention_bytes": 2 * GIB},
    "staging": {"retention_ms": 3 * DAY_MS, "retention_bytes": 2 * GIB},
    "prod": {"retention_ms": 7 * DAY_MS, "retention_bytes": 10 * GIB},
}
DEFAULT_KAFKA_RETENTION_CEILING = {"retention_ms": 1 * DAY_MS, "retention_bytes": 512 * MIB}

REDIS_MEMORY_CEILINGS_BYTES = {
    "int": 64 * MIB,
    "dev": 64 * MIB,
    "qa": 128 * MIB,
    "uat": 128 * MIB,
    "staging": 128 * MIB,
    "prod": 512 * MIB,
}
DEFAULT_REDIS_MEMORY_CEILING_BYTES = 64 * MIB
NON_PROD_TTL_CLAMP_SECONDS = 300


class GuardrailError(ValueError):
    """Raised when guardrail parameters or inputs are invalid."""


def parse_kafka_topic_prefix(topic: str) -> tuple[str, str, str] | None:
    """Return (application, environment, '<app>.<env>') for managed topics, else None."""
    if not topic or topic.startswith("__"):
        return None
    m = KAFKA_TOPIC_RE.fullmatch(topic.strip())
    if not m:
        return None
    app, env, _rest = m.groups()
    return app, env, f"{app}.{env}"


def parse_redis_key_prefix(key: str) -> tuple[str, str, str] | None:
    """Return (application, environment, '<app>:<env>') for managed Redis keys, else None."""
    if not key:
        return None
    m = REDIS_KEY_RE.fullmatch(key.strip())
    if not m:
        return None
    app, env, _rest = m.groups()
    return app, env, f"{app}:{env}"


def _parse_int_or_none(value) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise GuardrailError(f"Invalid integer Kafka config value: {value!r}")
    try:
        return int(str(value).strip())
    except ValueError as exc:
        raise GuardrailError(f"Invalid integer Kafka config value: {value!r}") from exc


def _validate_cli_arg(value: str, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or value.strip().startswith("-")
        or any(ch.isspace() or ord(ch) < 32 for ch in value)
    ):
        raise GuardrailError(f"Invalid {label} for CLI command: {value!r}")
    return value


def _escape_prom_label(value: object) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "")


def plan_kafka_retention_enforcement(
    topic_configs: dict[str, dict],
    *,
    ceilings: dict[str, dict] | None = None,
    bootstrap_server: str = "localhost:9092",
) -> dict:
    """Inspect managed Kafka topics and plan retention clamps for any exceeding environment ceilings.

    Topics whose existing retention.ms / retention.bytes are already stricter than
    the environment ceiling are left untouched (never extended). Unbounded (-1)
    or unset values are clamped to the environment ceiling.
    """
    limits = ceilings or KAFKA_RETENTION_CEILINGS
    _validate_cli_arg(bootstrap_server, "bootstrap_server")
    actions = []
    violations_by_prefix: dict[str, dict] = {}
    checked = 0

    for topic in sorted(topic_configs.keys()):
        parsed = parse_kafka_topic_prefix(topic)
        if parsed is None:
            continue
        _validate_cli_arg(topic, "topic")
        checked += 1
        app, env, prefix = parsed
        ceiling = limits.get(env, DEFAULT_KAFKA_RETENTION_CEILING)
        cfg = topic_configs[topic] or {}
        cur_ms = _parse_int_or_none(cfg.get("retention.ms"))
        cur_bytes = _parse_int_or_none(cfg.get("retention.bytes"))

        updates = {}
        reasons = []
        if cur_ms is None or cur_ms < 0 or cur_ms > ceiling["retention_ms"]:
            updates["retention.ms"] = str(ceiling["retention_ms"])
            reasons.append(f"retention.ms={cur_ms} > ceiling {ceiling['retention_ms']}")
        if cur_bytes is None or cur_bytes < 0 or cur_bytes > ceiling["retention_bytes"]:
            updates["retention.bytes"] = str(ceiling["retention_bytes"])
            reasons.append(f"retention.bytes={cur_bytes} > ceiling {ceiling['retention_bytes']}")

        entry = violations_by_prefix.setdefault(
            prefix, {"environment_prefix": prefix, "application": app, "environment": env, "exceeded_topics": 0}
        )
        if updates:
            entry["exceeded_topics"] += 1
            config_arg = ",".join(f"{k}={v}" for k, v in sorted(updates.items()))
            actions.append({
                "topic": topic,
                "application": app,
                "environment": env,
                "environment_prefix": prefix,
                "updates": updates,
                "reasons": reasons,
                "command": [
                    "/opt/kafka/bin/kafka-configs.sh",
                    "--bootstrap-server",
                    bootstrap_server,
                    "--alter",
                    "--entity-type",
                    "topics",
                    "--entity-name",
                    topic,
                    "--add-config",
                    config_arg,
                ],
            })

    return {
        "checked_topics": checked,
        "exceeded_topics": len(actions),
        "prefixes": sorted(violations_by_prefix.values(), key=lambda x: x["environment_prefix"]),
        "actions": actions,
    }


def _redis_prefix_action(status: str, can_clamp_ttl: bool, app: str, env: str) -> str:
    if status != "exceeded":
        return "none"
    if can_clamp_ttl:
        return f"Apply EXPIRE <key> {NON_PROD_TTL_CLAMP_SECONDS} NX on non-expiring keys under {app}:{env}:*"
    return "Alert owner and raise Redis capacity; never auto-evict prod keys"


def _evaluate_redis_prefix(prefix: str, raw_used, limits: dict[str, int], warn_ratio: float) -> dict | None:
    if isinstance(raw_used, bool) or not isinstance(raw_used, int) or raw_used < 0:
        raise GuardrailError(f"Invalid Redis memory usage for {prefix!r}: {raw_used!r}")
    parts = prefix.split(":")
    if len(parts) < 2:
        return None
    app, env = parts[0], parts[1].strip().lower()
    limit = int(limits.get(env, DEFAULT_REDIS_MEMORY_CEILING_BYTES))
    ratio = round(raw_used / limit, 4) if limit > 0 else 1.0
    status = "exceeded" if raw_used > limit else ("warning" if ratio >= warn_ratio else "ok")
    can_clamp_ttl = env not in ("prod", "production")
    action = _redis_prefix_action(status, can_clamp_ttl, app, env)
    return {
        "environment_prefix": f"{app}:{env}",
        "application": app,
        "environment": env,
        "used_bytes": raw_used,
        "limit_bytes": limit,
        "utilization_ratio": ratio,
        "status": status,
        "recommended_action": action,
        "auto_ttl_clamp_allowed": can_clamp_ttl,
    }


def evaluate_redis_memory_ceilings(
    prefix_usage_bytes: dict[str, int],
    *,
    ceilings: dict[str, int] | None = None,
    warn_ratio: float = 0.80,
) -> dict:
    """Evaluate sampled Redis memory bytes per `<app>:<env>` prefix against environment ceilings."""
    if (
        isinstance(warn_ratio, bool)
        or not isinstance(warn_ratio, (int, float))
        or not math.isfinite(float(warn_ratio))
        or not (0.0 < float(warn_ratio) <= 1.0)
    ):
        raise GuardrailError(f"warn_ratio must be in (0, 1], got {warn_ratio!r}")
    limits = ceilings or REDIS_MEMORY_CEILINGS_BYTES
    results = []
    breaches = []
    for prefix in sorted(prefix_usage_bytes.keys()):
        item = _evaluate_redis_prefix(prefix, prefix_usage_bytes[prefix], limits, warn_ratio)
        if item is None:
            continue
        results.append(item)
        if item["status"] == "exceeded":
            breaches.append(item)
    return {
        "checked_prefixes": len(results),
        "exceeded_prefixes": len(breaches),
        "prefixes": results,
    }


def render_guardrail_metrics(kafka_audit: dict | None = None, redis_audit: dict | None = None) -> str:
    """Render Prometheus textfile exposition metrics for Kafka retention and Redis memory guardrails."""
    lines = []
    if kafka_audit is not None:
        lines.append("# HELP swirl_cloud_kafka_environment_retention_exceeded Managed Kafka topics exceeding their environment retention ceiling.")
        lines.append("# TYPE swirl_cloud_kafka_environment_retention_exceeded gauge")
        for p in kafka_audit.get("prefixes", []):
            lines.append(
                f'swirl_cloud_kafka_environment_retention_exceeded{{environment_prefix="{_escape_prom_label(p["environment_prefix"])}",'
                f'environment="{_escape_prom_label(p["environment"])}"}} {p["exceeded_topics"]}'
            )
    if redis_audit is not None:
        lines.append("# HELP swirl_cloud_redis_environment_memory_bytes Sampled Redis memory usage per application environment prefix.")
        lines.append("# TYPE swirl_cloud_redis_environment_memory_bytes gauge")
        for p in redis_audit.get("prefixes", []):
            lines.append(
                f'swirl_cloud_redis_environment_memory_bytes{{environment_prefix="{_escape_prom_label(p["environment_prefix"])}",'
                f'environment="{_escape_prom_label(p["environment"])}"}} {p["used_bytes"]}'
            )
        lines.append("# HELP swirl_cloud_redis_environment_memory_limit_bytes Configured Redis memory ceiling per application environment prefix.")
        lines.append("# TYPE swirl_cloud_redis_environment_memory_limit_bytes gauge")
        for p in redis_audit.get("prefixes", []):
            lines.append(
                f'swirl_cloud_redis_environment_memory_limit_bytes{{environment_prefix="{_escape_prom_label(p["environment_prefix"])}",'
                f'environment="{_escape_prom_label(p["environment"])}"}} {p["limit_bytes"]}'
            )
    return "\n".join(lines) + ("\n" if lines else "")
