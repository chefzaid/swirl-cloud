#!/usr/bin/env python3
"""Tests for Energy (kWh) and Carbon (kgCO2e) Showback (TODO §34 / ADR 0061)."""

import json
from pathlib import Path
import sys
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import carbon_showback as cs  # noqa: E402


class CarbonShowbackTests(unittest.TestCase):
    def test_allocates_energy_and_scope2_carbon_conserving_exact_server_total(self):
        # 100 W server at PUE 1.2 -> 120 W * 730h / 1000 = 87.6 kWh/month
        # France 32 gCO2e/kWh -> 87.6 * 0.032 = 2.8032 kgCO2e/month
        report = cs.compute_carbon_showback(
            nodes=[{"node": "swirl-01", "average_watts": 100.0, "allocatable_cpu": 8.0, "allocatable_memory_gib": 32.0}],
            workloads=[
                {"node": "swirl-01", "namespace": "apps", "workload": "shop", "cpu_cores": 4.0, "memory_gib": 16.0},
                {"node": "swirl-01", "namespace": "infra", "workload": "postgres", "cpu_cores": 2.0, "memory_gib": 8.0},
            ],
            country="FR",
            pue=1.2,
        )
        self.assertTrue(report["conserves_energy_total"])
        self.assertAlmostEqual(report["total_kwh_monthly"], 87.6, places=3)
        self.assertAlmostEqual(report["allocated_kwh_monthly"], 65.7, places=3)
        self.assertAlmostEqual(report["idle_kwh_monthly"], 21.9, places=3)
        self.assertAlmostEqual(report["total_kgco2e_monthly"], 2.8032, places=4)
        by_ns = {n["namespace"]: n for n in report["namespaces"]}
        self.assertAlmostEqual(by_ns["apps"]["kwh_monthly"], 43.8, places=3)
        self.assertAlmostEqual(by_ns["infra"]["kwh_monthly"], 21.9, places=3)

        md = cs.render_markdown_report(report)
        self.assertIn("32.0 gCO2e/kWh", md)
        self.assertIn("87.60", md)
        escaped_md = cs.render_markdown_report({**report, "namespaces": [{"namespace": "apps|evil\ninjected", "kwh_monthly": 1.0, "kgco2e_monthly": 0.1}]})
        self.assertIn("apps\\|evil injected", escaped_md)

    def test_rejects_invalid_country_negative_watts_and_bad_pue(self):
        with self.assertRaises(cs.CarbonShowbackError):
            cs.lookup_grid_intensity("XX")
        with self.assertRaises(cs.CarbonShowbackError):
            cs.watts_to_monthly_kwh(-10.0)
        with self.assertRaises(cs.CarbonShowbackError):
            cs.watts_to_monthly_kwh(100.0, pue=0.8)
        with self.assertRaises(cs.CarbonShowbackError):
            cs.watts_to_monthly_kwh(float("nan"))
        with self.assertRaises(cs.CarbonShowbackError):
            cs.watts_to_monthly_kwh(100.0, pue=float("nan"))
        with self.assertRaises(cs.CarbonShowbackError):
            cs.watts_to_monthly_kwh(True)
        with self.assertRaises(cs.CarbonShowbackError):
            cs.compute_carbon_showback(
                nodes=[{"node": "n1", "average_watts": 100.0, "allocatable_cpu": 8.0, "allocatable_memory_gib": 32.0}],
                workloads=[{"node": "n1", "namespace": "apps", "workload": "w", "cpu_cores": float("nan"), "memory_gib": 1.0}],
                country="FR",
            )

    def test_prometheus_rules_and_platform_reports_wire_carbon_metrics(self):
        rules = (ROOT / "k8s/files/prometheus/rules.yaml").read_text(encoding="utf-8")
        for rec in (
            "swirl_cloud_grid_carbon_intensity_gco2_per_kwh",
            "swirl_cloud_energy_node_kwh_monthly",
            "swirl_cloud_energy_namespace_kwh_monthly",
            "swirl_cloud_carbon_namespace_kgco2e_monthly",
            "swirl_cloud_carbon_total_kgco2e_monthly",
        ):
            self.assertIn(f"record: {rec}", rules)

        docs = list(yaml.safe_load_all((ROOT / "k8s/platform/platform-reports.yaml").read_text(encoding="utf-8")))
        cm = next(d for d in docs if d and d.get("kind") == "ConfigMap")
        props = json.loads(cm["data"]["index-template.json"])["template"]["mappings"]["properties"]
        self.assertEqual(props["kwh_monthly"], {"type": "double"})
        self.assertEqual(props["kgco2e_monthly"], {"type": "double"})
        self.assertIn("swirl_cloud_carbon_namespace_kgco2e_monthly", cm["data"]["snapshot.mjs"])


if __name__ == "__main__":
    unittest.main()
