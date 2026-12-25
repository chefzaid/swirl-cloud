#!/usr/bin/env python3
"""Tests for default per-application Prometheus alert pack generator and
publish-application-alerts.py fallback integration (TODO §52)."""

from __future__ import annotations

import importlib.util
import io
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from default_app_alerts import render_default_application_alerts  # noqa: E402
from environment_onboarding import publish_application_alerts  # noqa: E402
from repository_onboarding import OnboardingError  # noqa: E402

spec = importlib.util.spec_from_file_location("pub_app_alerts", ROOT / "scripts/publish-application-alerts.py")
pub_cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pub_cli)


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

    def test_publish_application_alerts_uses_default_fallback_and_respects_dry_run(self) -> None:
        applied = []

        def fake_kubectl(*args, resource=None):
            applied.append((args, resource))
            return None

        with mock.patch("environment_onboarding.subprocess.run", return_value=mock.Mock(returncode=0, stdout="", stderr="")):
            dry = publish_application_alerts(
                fake_kubectl,
                "shop",
                None,
                None,
                {"apps-int", "apps"},
                default_alerts_runbook_url="https://docs.example.eu/runbooks",
                dry_run=True,
            )
            self.assertIn("ShopPodCrashLooping", dry)
            self.assertEqual([], applied, "dry-run must not apply ConfigMaps")

            live = publish_application_alerts(
                fake_kubectl,
                "shop",
                None,
                None,
                {"apps-int", "apps"},
                default_alerts_runbook_url="https://docs.example.eu/runbooks",
                dry_run=False,
            )
            self.assertIn("ShopPodCrashLooping", live)
            self.assertEqual(1, len(applied))
            self.assertEqual("application-alerts-shop", applied[0][1]["metadata"]["name"])
            self.assertEqual("true", applied[0][1]["metadata"]["labels"]["swirl-cloud.io/prometheus-rules"])

    def test_cli_default_alerts_rejects_reserved_namespace_and_validates_dry_run(self) -> None:
        with self.assertRaisesRegex(OnboardingError, "not an allowed application namespace"):
            pub_cli.main(["--application", "shop", "--default-alerts", "--namespaces", "infra", "--dry-run"])

        out = io.StringIO()
        with mock.patch.object(pub_cli, "kubectl", return_value={
            "data": {"PLATFORM_DOMAIN": "example.eu", "GITLAB_GROUP_PATH": "org", "GITLAB_PROJECT_NAME": "cloud"}
        }), mock.patch("environment_onboarding.subprocess.run", return_value=mock.Mock(returncode=0, stdout="", stderr="")), \
                redirect_stdout(out):
            pub_cli.main(["--application", "shop", "--default-alerts", "--namespaces", "apps-int,apps", "--dry-run"])
        self.assertIn("[DRY-RUN] Validated default alerts (apps, apps-int) for shop", out.getvalue())


if __name__ == "__main__":
    unittest.main()
