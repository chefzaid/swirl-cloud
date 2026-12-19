#!/usr/bin/env python3
"""Tests for tenant-scoped PrometheusRule & AlertmanagerConfig compiler."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import tenant_observability as tobs  # noqa: E402


class TenantObservabilityTest(unittest.TestCase):
    def test_renders_pinned_tenant_rules_and_custom_thresholds(self):
        pr = tobs.render_tenant_prometheus_rule(
            org="acme",
            project="payments",
            thresholds={"vm_cpu_steal_ratio": 0.05, "volume_used_ratio": 0.90},
            custom_rules=[
                {
                    "alert": "TenantHighErrorRate",
                    "expr": 'rate(http_requests_total{namespace="tenant-acme-payments",status=~"5.."}[5m]) > 1',
                    "severity": "critical",
                }
            ],
        )
        self.assertEqual(pr["metadata"]["namespace"], "tenant-acme-payments")
        rules = pr["spec"]["groups"][0]["rules"]
        self.assertEqual(len(rules), 5)
        self.assertIn("> 0.05", rules[0]["expr"])
        self.assertIn("> 0.9", rules[1]["expr"])
        for rule in rules:
            self.assertIn('namespace="tenant-acme-payments"', rule["expr"])

        am = tobs.render_tenant_alertmanager_config(
            org="acme",
            project="payments",
            webhook_url="https://hooks.acme.example.eu/alerts",
        )
        self.assertEqual(am["metadata"]["namespace"], "tenant-acme-payments")
        self.assertEqual(am["spec"]["route"]["matchers"][0]["value"], "acme")

    def test_refuses_cross_tenant_promql_regex_namespace_and_ssrf_webhooks(self):
        # Cross-tenant namespace reference blocked
        with self.assertRaises(tobs.TenantObservabilityError):
            tobs.render_tenant_prometheus_rule(
                org="acme",
                project="payments",
                custom_rules=[
                    {
                        "alert": "StealOtherTenant",
                        "expr": 'up{namespace="tenant-beta-core"} == 0',
                    }
                ],
            )

        # Regex namespace matcher blocked
        with self.assertRaises(tobs.TenantObservabilityError):
            tobs.validate_tenant_promql('up{namespace=~"tenant-.*"} == 0', "tenant-acme-payments")

        # Unscoped metric without namespace matcher blocked
        with self.assertRaises(tobs.TenantObservabilityError):
            tobs.validate_tenant_promql("node_cpu_seconds_total > 0", "tenant-acme-payments")

        # Single-quoted, backtick, exported_namespace, multi-selector, function-wrapped, comparison, and bare-OR bypasses blocked
        for bypass in (
            "up{namespace='infra'} == 0",
            "up{namespace=`infra`} == 0",
            'up{namespace="tenant-acme-payments"} or up{namespace="infra"}',
            'up{namespace="tenant-acme-payments"} or up{job="vault"}',
            'up{namespace="tenant-acme-payments"} or kube_pod_info',
            'up{namespace="tenant-acme-payments"} + count(kube_secret_info)',
            'sum(kube_pod_info) or up{namespace="tenant-acme-payments"}',
            'up{namespace="tenant-acme-payments"} > kube_node_info',
            'rate(kube_pod_info[5m]) + up{namespace="tenant-acme-payments"}',
            'trivy_image_vulnerabilities{namespace="tenant-acme-payments",exported_namespace="infra"} > 0',
            'up{namespace="tenant-acme-payments","namespace"=~".*"} == 0',
            'up{namespace="tenant-acme-payments","namespace"="infra"} == 0',
        ):
            with self.assertRaises(tobs.TenantObservabilityError, msg=f"Should reject PromQL bypass: {bypass}"):
                tobs.validate_tenant_promql(bypass, "tenant-acme-payments")

        # Valid aggregation with by (...) clause and label selector still accepted
        self.assertIn(
            'namespace="tenant-acme-payments"',
            tobs.validate_tenant_promql(
                'sum by (pod) (rate(http_requests_total{namespace="tenant-acme-payments",status=~"5.."}[5m])) > 0',
                "tenant-acme-payments",
            ),
        )

        # Invalid Alertmanager secret_name rejected
        with self.assertRaises(tobs.TenantObservabilityError):
            tobs.render_tenant_alertmanager_config(
                org="acme", project="payments", webhook_url="https://hooks.acme.example.eu/alerts",
                secret_name="../bad_secret",
            )

        # Non-finite / bool threshold and invalid duration rejected
        with self.assertRaises(tobs.TenantObservabilityError):
            tobs.validate_thresholds({"vm_cpu_steal_ratio": float("nan")})
        with self.assertRaises(tobs.TenantObservabilityError):
            tobs.validate_thresholds({"vm_cpu_steal_ratio": True})
        with self.assertRaises(tobs.TenantObservabilityError):
            tobs.render_tenant_prometheus_rule(
                org="acme", project="payments",
                custom_rules=[{"alert": "BadDur", "expr": 'up{namespace="tenant-acme-payments"} == 0', "for": "forever"}],
            )

        # Non-HTTPS or internal SSRF webhook blocked
        with self.assertRaises(tobs.TenantObservabilityError):
            tobs.render_tenant_alertmanager_config(
                org="acme", project="payments", webhook_url="http://hooks.acme.example.eu/alerts"
            )
        with self.assertRaises(tobs.TenantObservabilityError):
            tobs.render_tenant_alertmanager_config(
                org="acme", project="payments", webhook_url="https://alertmanager.infra.svc:9093/api"
            )


if __name__ == "__main__":
    unittest.main()
