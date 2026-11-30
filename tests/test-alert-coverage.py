#!/usr/bin/env python3
"""Every alert the platform raises has a promtool unit test in tests/prometheus
that names it, and a runbook: its runbook_url points to a heading in
docs/guides/alert-runbooks.md. A new alert without either fails here."""
from pathlib import Path
import re
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
RULES = yaml.safe_load((ROOT / "k8s/files/prometheus/rules.yaml").read_text())
ALERTS = {rule["alert"]: rule for group in RULES["groups"] for rule in group["rules"] if "alert" in rule}
# Alerts without a unit test here, and why.
UNTESTED = {
    "IndezyApiErrors": "an application's rule, to move to Indezy's repository (TODO § Application-owned alerts)",
    "IndezyApiSlow": "an application's rule, to move to Indezy's repository",
    "IndezyGeocodingTimeouts": "an application's rule, to move to Indezy's repository",
    "IndezyOfferSiteFailing": "an application's rule, to move to Indezy's repository",
    "IndezyOfferSiteFindsNothing": "an application's rule, to move to Indezy's repository",
}


def slug(heading):
    return re.sub(r"[^a-z0-9 -]", "", heading.strip().lower()).replace(" ", "-")


class AlertCoverage(unittest.TestCase):
    def test_every_alert_has_a_unit_test(self):
        tests = "\n".join(path.read_text() for path in sorted((ROOT / "tests/prometheus").glob("*.yaml")))
        named = set(re.findall(r'alertname="([A-Za-z0-9]+)"', tests))
        named |= {name for pattern in re.findall(r'alertname=~"([^"]+)"', tests) for name in ALERTS
                  if re.fullmatch(pattern, name)}
        untested = sorted(set(ALERTS) - named - set(UNTESTED))
        self.assertEqual([], untested, "add a promtool test in tests/prometheus (firing and not firing)")
        self.assertEqual([], sorted(set(UNTESTED) - set(ALERTS)), "an exemption names an alert that no longer exists")
        self.assertEqual([], sorted(set(UNTESTED) & named), "a tested alert is still exempted")

    def test_every_alert_has_a_runbook(self):
        headings = {slug(match[1]) for match in re.finditer(r"^#+\s+(.*)$", (ROOT / "docs/guides/alert-runbooks.md").read_text(), re.M)}
        problems = []
        for name, rule in sorted(ALERTS.items()):
            url = rule.get("annotations", {}).get("runbook_url", "")
            if not url.endswith("/docs/guides/alert-runbooks.md#" + url.rsplit("#", 1)[-1]) or "#" not in url:
                problems.append(f"{name}: runbook_url does not point into alert-runbooks.md")
            elif url.rsplit("#", 1)[1] not in headings:
                problems.append(f"{name}: no heading for #{url.rsplit('#', 1)[1]}")
        self.assertEqual([], problems)

    def test_every_alert_says_how_bad_and_whose(self):
        for name, rule in sorted(ALERTS.items()):
            with self.subTest(name):
                self.assertIn(rule["labels"].get("severity"), ("warning", "critical"))
                self.assertTrue(rule["labels"].get("owner"))
                self.assertTrue(rule.get("annotations", {}).get("summary"))


if __name__ == "__main__":
    unittest.main()
