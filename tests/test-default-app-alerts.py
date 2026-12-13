#!/usr/bin/env python3
"""Tests for default per-application Prometheus alert pack generator (TODO §52)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from default_app_alerts import render_default_application_alerts  # noqa: E402


class DefaultAppAlertsTests(unittest.TestCase):
    def test_generates_and_validates_all_eight_default_alerts(self) -> None:
        out = render_default_application_alerts(
            app_name="shop-api",
            namespaces=["shop-api-int", "shop-api-uat", "shop-api-prod"],
            runbook_base_url="https://docs.example.eu/runbooks/shop-api",
        )
        doc = yaml.safe_load(out)
        self.assertEqual(len(doc["groups"]), 1)
        group = doc["groups"][0]
        self.assertEqual(group["name"], "applications.shop-api.defaults")
        rules = group["rules"]
        self.assertEqual(len(rules), 8)
        names = [r["alert"] for r in rules]
        self.assertIn("ShopApiIngressErrorRateHigh", names)
        self.assertIn("ShopApiIngressLatencyHigh", names)
        self.assertIn("ShopApiPodCrashLooping", names)
        self.assertIn("ShopApiReplicasUnavailable", names)
        self.assertIn("ShopApiMemoryNearLimit", names)
        self.assertIn("ShopApiAutoscalerAtCeiling", names)
        self.assertIn("ShopApiCertificateExpiringSoon", names)
        self.assertIn("ShopApiJobFailed", names)
        for rule in rules:
            self.assertEqual(rule["labels"]["owner"], "application")
            self.assertEqual(rule["labels"]["application"], "shop-api")
            self.assertIn("shop-api-int|shop-api-prod|shop-api-uat", rule["expr"])

    def test_refuses_non_https_runbook_or_empty_namespaces(self) -> None:
        with self.assertRaises(ValueError):
            render_default_application_alerts(
                app_name="shop",
                namespaces=["shop-int"],
                runbook_base_url="http://docs.example.eu/runbooks",
            )
        with self.assertRaises(ValueError):
            render_default_application_alerts(
                app_name="shop",
                namespaces=[],
                runbook_base_url="https://docs.example.eu/runbooks",
            )


if __name__ == "__main__":
    unittest.main()
