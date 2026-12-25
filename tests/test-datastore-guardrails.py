#!/usr/bin/env python3
"""Tests for shared Kafka retention ceilings and Redis per-environment memory guardrails (TODO §49)."""

import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import datastore_guardrails as dg  # noqa: E402


def load_cli():
    spec = importlib.util.spec_from_file_location("enforce_datastore_guardrails", ROOT / "scripts/enforce-datastore-guardrails.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class DatastoreGuardrailsTests(unittest.TestCase):
    def test_kafka_retention_clamps_unbounded_and_excessive_topics_without_extending_stricter_ones(self):
        plan = dg.plan_kafka_retention_enforcement({
            "__consumer_offsets": {"retention.ms": "-1", "retention.bytes": "-1"},
            # int topic with unbounded retention (-1) -> must be clamped to 24h & 512 MiB
            "shop.int.orders": {"retention.ms": "-1", "retention.bytes": "-1"},
            # int topic already stricter (1h & 64 MiB) -> untouched
            "shop.int.ephemeral": {"retention.ms": str(dg.HOUR_MS), "retention.bytes": str(64 * dg.MIB)},
            # prod topic exceeding retention.ms (30d > 7d) but within retention.bytes (1 GiB < 10 GiB) -> clamp ms only
            "shop.prod.events": {"retention.ms": str(30 * dg.DAY_MS), "retention.bytes": str(1 * dg.GIB)},
        })
        self.assertEqual(plan["checked_topics"], 3)
        self.assertEqual(plan["exceeded_topics"], 2)
        by_topic = {a["topic"]: a for a in plan["actions"]}
        self.assertEqual(set(by_topic), {"shop.int.orders", "shop.prod.events"})
        self.assertEqual(
            by_topic["shop.int.orders"]["updates"],
            {"retention.ms": str(1 * dg.DAY_MS), "retention.bytes": str(512 * dg.MIB)},
        )
        self.assertEqual(
            by_topic["shop.prod.events"]["updates"],
            {"retention.ms": str(7 * dg.DAY_MS)},
        )
        self.assertIn("--entity-type", by_topic["shop.int.orders"]["command"])
        self.assertIn("shop.int.orders", by_topic["shop.int.orders"]["command"])

    def test_redis_memory_ceilings_detect_breaches_and_forbid_prod_auto_ttl_clamp(self):
        audit = dg.evaluate_redis_memory_ceilings({
            "shop:int": 80 * dg.MIB,     # > 64 MiB ceiling -> exceeded, TTL clamp allowed
            "shop:uat": 110 * dg.MIB,    # 85.9% of 128 MiB -> warning
            "shop:prod": 600 * dg.MIB,   # > 512 MiB ceiling -> exceeded, auto TTL clamp FORBIDDEN
            "billing:prod": 100 * dg.MIB,
        })
        self.assertEqual(audit["checked_prefixes"], 4)
        self.assertEqual(audit["exceeded_prefixes"], 2)
        by_p = {p["environment_prefix"]: p for p in audit["prefixes"]}
        self.assertEqual(by_p["shop:int"]["status"], "exceeded")
        self.assertTrue(by_p["shop:int"]["auto_ttl_clamp_allowed"])
        self.assertEqual(by_p["shop:uat"]["status"], "warning")
        self.assertEqual(by_p["shop:prod"]["status"], "exceeded")
        self.assertFalse(by_p["shop:prod"]["auto_ttl_clamp_allowed"])
        self.assertIn("never auto-evict prod", by_p["shop:prod"]["recommended_action"])
        self.assertEqual(by_p["billing:prod"]["status"], "ok")

        prom = dg.render_guardrail_metrics(
            kafka_audit=dg.plan_kafka_retention_enforcement({"shop.int.orders": {}}),
            redis_audit=audit,
        )
        self.assertIn('swirl_cloud_kafka_environment_retention_exceeded{environment_prefix="shop.int",environment="int"} 1', prom)
        self.assertIn('swirl_cloud_redis_environment_memory_bytes{environment_prefix="shop:int",environment="int"}', prom)
        self.assertIn('swirl_cloud_redis_environment_memory_limit_bytes{environment_prefix="shop:prod",environment="prod"}', prom)

        # Guard against CLI flag injection, bool values, NaN warn_ratio, and label escaping
        with self.assertRaises(dg.GuardrailError):
            dg.plan_kafka_retention_enforcement({"shop.int.orders": {}}, bootstrap_server="--command-config=/tmp/x")
        with self.assertRaises(dg.GuardrailError):
            dg.evaluate_redis_memory_ceilings({"shop:int": True})
        with self.assertRaises(dg.GuardrailError):
            dg.evaluate_redis_memory_ceilings({"shop:int": 100}, warn_ratio=float("nan"))
        escaped = dg.render_guardrail_metrics(
            redis_audit={"prefixes": [{"environment_prefix": 'a"b\nc', "environment": "int", "used_bytes": 1, "limit_bytes": 2}]}
        )
        self.assertIn(r'environment_prefix="a\"b\nc"', escaped)

    def test_cli_parses_kafka_configs_describe_output_and_alerts_have_runbooks(self):
        cli = load_cli()
        sample = """All configs for topic shop.int.orders are:
  retention.ms=604800000 sensitive=false synonyms={DYNAMIC_TOPIC_CONFIG:retention.ms=604800000}
  retention.bytes=-1 sensitive=false synonyms={DEFAULT_CONFIG:retention.bytes=-1}
"""
        parsed = cli.parse_kafka_configs_describe(sample)
        self.assertEqual(parsed["shop.int.orders"], {"retention.ms": "604800000", "retention.bytes": "-1"})

        rules_text = (ROOT / "k8s/files/prometheus/rules.yaml").read_text(encoding="utf-8")
        runbooks_text = (ROOT / "docs/guides/alert-runbooks.md").read_text(encoding="utf-8")
        for alert in ("KafkaEnvironmentRetentionExceeded", "RedisEnvironmentMemoryHigh"):
            self.assertIn(f"alert: {alert}", rules_text)
            self.assertIn(f"### {alert}", runbooks_text)

    def test_cli_writes_metrics_atomically_and_rejects_symlinks(self):
        import tempfile
        from unittest import mock

        cli = load_cli()
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            out = td / "guardrails.prom"
            with mock.patch.object(cli, "collect_live_kafka_topics", return_value={"shop.int.orders": {}}):
                rc = cli.main(["--audit", "--metrics-out", str(out), "--json"])
            self.assertEqual(rc, 0)
            self.assertIn('swirl_cloud_kafka_environment_retention_exceeded{environment_prefix="shop.int",environment="int"} 1', out.read_text(encoding="utf-8"))

            outside = td / "outside.prom"
            outside.write_text("keep-me", encoding="utf-8")
            link = td / "link.prom"
            link.symlink_to(outside)
            with mock.patch.object(cli, "collect_live_kafka_topics", return_value={}):
                rc_link = cli.main(["--audit", "--metrics-out", str(link)])
            self.assertEqual(rc_link, 1)
            self.assertEqual(outside.read_text(encoding="utf-8"), "keep-me")


if __name__ == "__main__":
    unittest.main()
