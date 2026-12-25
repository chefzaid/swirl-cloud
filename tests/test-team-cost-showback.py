#!/usr/bin/env python3
"""Tests for per-team cost showback (TODO §48)."""

import json
from pathlib import Path
import sys
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import team_cost_showback as tcs  # noqa: E402


class TeamCostShowbackTests(unittest.TestCase):
    def test_two_teams_sum_to_exact_platform_total_including_shared_and_idle(self):
        # 2 servers (89.90 + 49.90) + 12.50 offsite backup = 152.30 EUR total
        # Prime-number direct weights exercise exact largest-remainder cent conservation
        report = tcs.compute_team_showback(
            node_monthly_costs={"node-1": "89.90", "node-2": "49.90"},
            shared_monthly_costs={"offsite-backup": "12.50"},
            workloads=[
                {"namespace": "apps-billing-prod", "workload": "billing", "environment": "prod", "direct_monthly_cost": "33.33", "team": "payments"},
                {"namespace": "apps-billing-uat", "workload": "billing", "environment": "uat", "direct_monthly_cost": "10.00", "team": "payments"},
                {"namespace": "apps-portal-prod", "workload": "portal", "environment": "prod", "direct_monthly_cost": "21.67"},
            ],
            app_owners={"portal": "alice@example.internal"},
            owner_to_team={"alice@example.internal": "growth"},
            team_departments={"payments": "Finance", "growth": "Product"},
            currency="EUR",
            overhead_mode="proportional",
        )
        self.assertTrue(report["reconciles_exact_total"])
        self.assertEqual(report["platform_total_monthly_cost"], 152.30)
        self.assertEqual(report["teams_total_monthly_cost"], 152.30)
        by_team = {t["team"]: t for t in report["teams"]}
        self.assertEqual(set(by_team), {"growth", "payments"})
        self.assertAlmostEqual(
            by_team["growth"]["total_monthly_cost"] + by_team["payments"]["total_monthly_cost"],
            152.30,
            places=2,
        )
        self.assertEqual(by_team["payments"]["department"], "Finance")
        self.assertEqual(by_team["payments"]["by_environment"], {"prod": 33.33, "uat": 10.0})

        prom = tcs.render_prometheus_metrics(report)
        self.assertIn('swirl_cloud_cost_team_monthly{team="payments",department="Finance",currency="EUR"}', prom)
        md = tcs.render_markdown_section(report)
        self.assertIn("152.30 EUR", md)

        # Non-finite / bool costs refused; Prometheus & Markdown renderers escape control/delimiter chars
        with self.assertRaises(tcs.TeamCostError):
            tcs.compute_team_showback(node_monthly_costs={"node-1": "Infinity"}, workloads=[])
        with self.assertRaises(tcs.TeamCostError):
            tcs.compute_team_showback(node_monthly_costs={"node-1": True}, workloads=[])  # type: ignore[dict-item]
        escaped_report = tcs.compute_team_showback(
            node_monthly_costs={"node-1": 100},
            workloads=[{"workload": "api", "team": "core", "direct_monthly_cost": 50}],
            team_departments={"core": 'Ops "A"\n|injected'},
        )
        escaped_prom = tcs.render_prometheus_metrics(escaped_report)
        self.assertNotIn("\n|injected", escaped_prom)
        self.assertIn('department="Ops \\"A\\"\\n|injected"', escaped_prom)
        escaped_md = tcs.render_markdown_section(escaped_report)
        self.assertIn("\\|injected", escaped_md)

    def test_platform_overhead_mode_and_precedence_rules(self):
        report = tcs.compute_team_showback(
            node_monthly_costs={"node-1": 100},
            shared_monthly_costs={"dns": 10},
            workloads=[
                {"namespace": "apps-a", "workload": "svc-a", "environment": "prod", "direct_monthly_cost": 30},
                {"namespace": "apps-b", "workload": "svc-b", "environment": "prod", "direct_monthly_cost": 20, "team": "override-team"},
            ],
            namespace_teams={"apps-a": "team-a", "apps-b": "ignored-ns-team"},
            overhead_mode="platform",
        )
        self.assertTrue(report["reconciles_exact_total"])
        by_team = {t["team"]: t for t in report["teams"]}
        self.assertEqual(by_team["team-a"]["total_monthly_cost"], 30.0)
        self.assertEqual(by_team["override-team"]["total_monthly_cost"], 20.0)
        self.assertEqual(by_team["platform"]["total_monthly_cost"], 60.0)
        self.assertEqual(report["teams_total_monthly_cost"], 110.0)

        # Zero node cost with shared cost and non-zero direct estimates must still reconcile exact total
        zero_node = tcs.compute_team_showback(
            node_monthly_costs={"node-1": 0},
            shared_monthly_costs={"dns": 15},
            workloads=[{"namespace": "apps-a", "workload": "svc-a", "direct_monthly_cost": 30, "team": "team-a"}],
            overhead_mode="platform",
        )
        self.assertTrue(zero_node["reconciles_exact_total"])
        self.assertEqual(zero_node["teams_total_monthly_cost"], 15.0)

    def test_rules_dashboard_and_platform_report_wire_team_cost_metric(self):
        rules_text = (ROOT / "k8s/files/prometheus/rules.yaml").read_text(encoding="utf-8")
        self.assertIn("record: swirl_cloud_cost_team_direct_monthly", rules_text)
        self.assertIn("record: swirl_cloud_cost_team_monthly", rules_text)

        dash = json.loads((ROOT / "k8s/files/dashboards/cost-showback.json").read_text(encoding="utf-8"))
        exprs = [t["expr"] for p in dash["panels"] for t in p.get("targets", []) if "expr" in t]
        self.assertTrue(any("swirl_cloud_cost_team_monthly" in e for e in exprs))

        reports_docs = list(yaml.safe_load_all((ROOT / "k8s/platform/platform-reports.yaml").read_text(encoding="utf-8")))
        cm = next(d for d in reports_docs if d and d.get("kind") == "ConfigMap")
        mapping = json.loads(cm["data"]["index-template.json"])
        self.assertEqual(mapping["template"]["mappings"]["properties"]["team"], {"type": "keyword"})
        self.assertIn("swirl_cloud_cost_team_monthly", cm["data"]["snapshot.mjs"])


if __name__ == "__main__":
    unittest.main()
