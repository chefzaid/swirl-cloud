#!/usr/bin/env python3
"""Tests for KEDA ScaledObject application-metric & scale-to-zero compiler (TODO §49)."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import keda_autoscaler as ka  # noqa: E402


class KedaAutoscalerTests(unittest.TestCase):
    def test_compiles_kafka_lag_http_rps_and_office_hours_scale_to_zero(self) -> None:
        so = ka.compile_scaled_object(
            app_name="orders-worker",
            namespace="apps-int",
            env="int",
            min_replicas=0,
            max_replicas=6,
            kafka_trigger={"topic": "orders.created", "consumer_group": "orders-worker-int", "lag_threshold": 50, "auth_ref": "orders-kafka-scram"},
            http_rps_trigger={"target_rps": 30},
            office_hours_cron={"timezone": "Europe/Paris", "desired_replicas": 1},
        )
        self.assertEqual("keda.sh/v1alpha1", so["apiVersion"])
        self.assertEqual("ScaledObject", so["kind"])
        self.assertEqual(0, so["spec"]["minReplicaCount"])
        self.assertEqual(6, so["spec"]["maxReplicaCount"])
        types = [t["type"] for t in so["spec"]["triggers"]]
        self.assertEqual(["kafka", "prometheus", "cron"], types)
        self.assertEqual("orders-kafka-scram", so["spec"]["triggers"][0]["authenticationRef"]["name"])
        self.assertEqual("kafka.infra.svc.cluster.local:9094", so["spec"]["triggers"][0]["metadata"]["bootstrapServers"])
        self.assertIn('namespace="apps-int"', so["spec"]["triggers"][1]["metadata"]["query"])

    def test_enforces_prod_scale_to_zero_guard_auth_ref_and_namespace_isolation(self) -> None:
        with self.assertRaises(ka.KedaAutoscalerError):
            ka.compile_scaled_object(
                app_name="orders-api", namespace="apps", env="prod",
                min_replicas=0, max_replicas=4, http_rps_trigger={"target_rps": 50},
            )
        with self.assertRaises(ka.KedaAutoscalerError):
            ka.compile_scaled_object(
                app_name="orders-worker", namespace="apps-int", env="int",
                kafka_trigger={"topic": "orders", "consumer_group": "cg", "auth_ref": ""},
            )
        with self.assertRaises(ka.KedaAutoscalerError):
            ka.compile_scaled_object(
                app_name="orders-api", namespace="apps-int", env="int",
                http_rps_trigger={"target_rps": 10, "query": 'sum(rate(http_total{namespace="infra"}[1m]))'},
            )
        # PromQL regex, single-quote, multi-selector, and bare-OR bypasses must also be blocked
        for bad_q in (
            'sum(rate(http_total{namespace=~"apps-int"}[1m]))',
            "sum(rate(http_total{namespace='infra'}[1m]))",
            'up{namespace="apps-int"} or up{job="vault"}',
            'up{namespace="apps-int"} or kube_pod_info',
        ):
            with self.assertRaises(ka.KedaAutoscalerError, msg=f"Should reject KEDA PromQL: {bad_q}"):
                ka.compile_scaled_object(
                    app_name="orders-api", namespace="apps-int", env="int",
                    http_rps_trigger={"target_rps": 10, "query": bad_q},
                )
        with self.assertRaises(ka.KedaAutoscalerError):
            ka.compile_scaled_object(
                app_name="orders-api", namespace="apps-int", env="int",
                http_rps_trigger={"target_rps": float("nan")},
            )
        with self.assertRaises(ka.KedaAutoscalerError):
            ka.compile_scaled_object(
                app_name="orders-api", namespace="apps-int", env="int",
                office_hours_cron={"timezone": "Mars/Olympus", "start": "0 8 * * 1-5", "end": "0 19 * * 1-5"},
            )
        with self.assertRaises(ka.KedaAutoscalerError):
            ka.compile_scaled_object(
                app_name="orders-api", namespace="apps-int", env="int",
                office_hours_cron={"timezone": "Europe/Paris", "start": "not-a-cron", "end": "0 19 * * 1-5"},
            )
        with self.assertRaises(ka.KedaAutoscalerError):
            ka.compile_scaled_object(app_name="orders-api", namespace="apps-int", env="int")
        # Reserved platform namespaces, boolean replicas, and invalid 5-word cron strings refused
        with self.assertRaises(ka.KedaAutoscalerError):
            ka.compile_scaled_object(
                app_name="orders-api", namespace="infra", env="prod", http_rps_trigger={"target_rps": 10},
            )
        with self.assertRaises(ka.KedaAutoscalerError):
            ka.compile_scaled_object(
                app_name="orders-api", namespace="apps-int", env="int",
                min_replicas=True, http_rps_trigger={"target_rps": 10},
            )
        with self.assertRaises(ka.KedaAutoscalerError):
            ka.compile_scaled_object(
                app_name="orders-api", namespace="apps-int", env="int",
                office_hours_cron={"timezone": "Europe/Paris", "start": "a b c d e", "end": "0 19 * * 1-5"},
            )
        # String "false" must not bypass prod scale-to-zero guard; invalid URLs/bootstrap rejected
        with self.assertRaises(ka.KedaAutoscalerError):
            ka.compile_scaled_object(
                app_name="orders-api", namespace="apps", env="prod",
                min_replicas=0, max_replicas=4, http_rps_trigger={"target_rps": 50},
                allow_prod_scale_to_zero="false",  # type: ignore[arg-type]
            )
        with self.assertRaises(ka.KedaAutoscalerError):
            ka.compile_scaled_object(
                app_name="orders-api", namespace="apps-int", env="int",
                http_rps_trigger={"target_rps": 10},
                prometheus_address="file:///etc/passwd",
            )
        with self.assertRaises(ka.KedaAutoscalerError):
            ka.compile_scaled_object(
                app_name="orders-worker", namespace="apps-int", env="int",
                kafka_trigger={"topic": "orders", "consumer_group": "cg", "auth_ref": "auth", "bootstrap_servers": "kafka:9094\nevil"},
            )


if __name__ == "__main__":
    unittest.main()
