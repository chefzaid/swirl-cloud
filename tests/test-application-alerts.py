#!/usr/bin/env python3
"""Guards for application-owned alerts: an application's rules of the usual
kinds (a counter, a ratio, a percentile, an age) pass the check; a rule reading another namespace, an
unscoped series, a recording rule or a rule without its owner label, severity
or runbook is refused; every published rule is labelled with its application;
onboarding publishes the checked file as a labelled ConfigMap after the
running Prometheus's promtool accepts it, removes it when the contract drops
it, and Prometheus loads such ConfigMaps from infra only."""
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts/lib"))
import application_alerts as alerts  # noqa: E402
import environment_onboarding  # noqa: E402
import repository_onboarding  # noqa: E402
from repository_onboarding import OnboardingError  # noqa: E402


def shop_rules():
    """Rules of the kinds an application keeps (Indezy's moved to its repository on 2026-12-07)."""
    def alert(name, expr):
        return {"alert": name, "expr": expr, "for": "10m", "labels": {"severity": "warning", "owner": "application"},
                "annotations": {"runbook_url": "https://gitlab.example.com/shop/-/blob/main/docs/operations.md#" + name.lower(),
                                "summary": name, "description": 'Value {{ $value | printf "%.0f" }} for {{ $labels.site }}.'}}
    selector = 'namespace="apps",app="shop-server",uri!~".*actuator.*"'
    return {"groups": [{"name": "shop", "rules": [
        alert("ShopSiteFailing", 'max by (site) (shop_site_consecutive_failures{namespace="apps",app="shop-server"}) >= 3'),
        alert("ShopSiteFindsNothing", 'max by (site) (max_over_time(shop_site_last_found{namespace="apps"}[24h])) == 0\n'
                                      'and max by (site) (shop_site_last_success_age_seconds{namespace="apps"}) < 86400'),
        alert("ShopLookupTimeouts", 'sum(increase(shop_lookup_timeouts_total{namespace="apps"}[1h])) > 20'),
        alert("ShopApiErrors", f'sum(rate(http_server_requests_seconds_count{{{selector},status=~"5.."}}[10m]))\n'
                               f'/ sum(rate(http_server_requests_seconds_count{{{selector}}}[10m])) > 0.05'),
        alert("ShopApiSlow", f'histogram_quantile(0.95, sum by (le) (rate(http_server_requests_seconds_bucket{{{selector}}}[10m]))) > 1'),
    ]}]}


def rule(expr, **changes):
    base = {"alert": "ShopDown", "expr": expr, "for": "5m", "labels": {"severity": "warning", "owner": "application"},
            "annotations": {"summary": "s", "description": "d", "runbook_url": "https://gitlab.example.com/shop/-/blob/main/RUNBOOK.md"}}
    base.update(changes)
    return yaml.safe_dump({"groups": [{"name": "shop", "rules": [base]}]})


class Check(unittest.TestCase):
    def test_an_applications_usual_rules_pass_as_its_own(self):
        published = yaml.safe_load(alerts.validate(yaml.safe_dump(shop_rules()), "shop", {"apps"}))
        self.assertEqual(["applications.shop.shop"], [g["name"] for g in published["groups"]])
        self.assertEqual({"shop"}, {r["labels"]["application"] for g in published["groups"] for r in g["rules"]})
        self.assertEqual(5, len(published["groups"][0]["rules"]))

    def test_scoped_expressions_pass(self):
        for expr in ('up{namespace="apps",app="shop"} == 0',
                     'sum by (namespace) (rate(http_requests_total{namespace=~"apps|apps-shop-int"}[5m])) > 1',
                     'histogram_quantile(0.95, sum by (le) (rate(x_bucket{namespace="apps"}[10m]))) > 1',
                     'x{namespace="apps"} offset 1h > 0 and on (pod) y{namespace="apps",path=~"/a{1}"}',
                     'absent(up{namespace="apps",job="shop"})', 'time() - shop_last_run{namespace="apps"} > 3600'):
            with self.subTest(expr):
                alerts.validate(rule(expr), "shop", {"apps", "apps-shop-int"})

    def test_reads_outside_the_application_are_refused(self):
        cases = {'up == 0': "not limited", 'up{namespace="infra"} == 0': "outside the application's",
                 'up{namespace=~".*"} == 0': "not limited", 'up{namespace=~"apps|infra"} == 0': "outside",
                 'up{namespace!="infra"} == 0': "not limited", 'x{namespace="apps"} / y': "y is not limited",
                 'x{namespace="apps"} and on(job) kube_pod_info': "kube_pod_info",
                 '{__name__=~"vault.*",namespace="apps"} > 0': "__name__", 'vector(1)': "reads no series",
                 'rate(x{namespace="apps"}[5m] > 1': "unbalanced"}
        for expr, reason in cases.items():
            text = rule(expr)
            with self.subTest(expr), self.assertRaisesRegex(alerts.AlertRulesError, reason):
                alerts.validate(text, "shop", {"apps"})

    def test_rule_shape_is_enforced(self):
        scoped = 'up{namespace="apps"} == 0'
        cases = [
            (rule(scoped, labels={"severity": "warning", "owner": "platform"}), "owner: application"),
            (rule(scoped, labels={"severity": "page", "owner": "application"}), "severity"),
            (rule(scoped, labels={"severity": "warning", "owner": "application", "application": "billing"}), "belongs to the platform"),
            (rule(scoped, annotations={"summary": "s", "description": "d", "runbook_url": "http://insecure"}), "https runbook_url"),
            (rule(scoped, alert="shop_down"), "CamelCase"),
            (yaml.safe_dump({"groups": [{"name": "r", "rules": [{"record": "shop:up", "expr": scoped}]}]}), "only alerting rules"),
            (yaml.safe_dump({"groups": [], "extra": 1}), "groups list and nothing else"),
            ("groups: [", "not YAML")]
        for text, reason in cases:
            with self.subTest(reason), self.assertRaisesRegex(alerts.AlertRulesError, reason):
                alerts.validate(text, "shop", {"apps"})
        twice = yaml.safe_dump({"groups": [{"name": "a", "rules": [yaml.safe_load(rule(scoped))["groups"][0]["rules"][0]] * 2}]})
        with self.assertRaisesRegex(alerts.AlertRulesError, "unique"):
            alerts.validate(twice, "shop", {"apps"})


    def test_templates_and_comments_cannot_read_other_series(self):
        scoped = 'up{namespace="apps"} == 0'
        runbook = "https://gitlab.example.com/shop/-/blob/main/RUNBOOK.md"
        for description in ('{{ $labels.pod }} is down for {{ $value | humanizeDuration }}',
                            '{{ $value | printf "%.0f" }} failures', '{{ $value }} at {{ $labels.instance }}'):
            with self.subTest(description):
                alerts.validate(rule(scoped, annotations={"summary": "s", "description": description, "runbook_url": runbook}),
                                "shop", {"apps"})
        for description in ('{{ range query "kube_secret_info" }}{{ .Labels.secret }} {{ end }}',
                            '{{ with query "up" }}{{ . }}{{ end }}', '{{ $value | printf "%s" }}', '{{- $value }}', '{{ template "x" }}'):
            text = rule(scoped, annotations={"summary": "s", "description": description, "runbook_url": runbook})
            with self.subTest(description), self.assertRaisesRegex(alerts.AlertRulesError, "may template only"):
                alerts.validate(text, "shop", {"apps"})
        text = rule(scoped, labels={"severity": "warning", "owner": "application", "team": '{{ range query "up" }}x{{ end }}'})
        with self.assertRaisesRegex(alerts.AlertRulesError, "may template only"):
            alerts.validate(text, "shop", {"apps"})
        # A comment hid the rest of the expression from the selector scan.
        hidden = rule('up{namespace="apps"} # \'\n or on() kube_secret_info\n# \'')
        with self.assertRaisesRegex(alerts.AlertRulesError, "comments"):
            alerts.validate(hidden, "shop", {"apps"})
        alerts.validate(rule('x{namespace="apps",path="/a#b"} > 0'), "shop", {"apps"})


class Contract(unittest.TestCase):
    BASE = {"inventory": "infra/deployment-environments.json", "settingsDirectory": "infra/environments",
            "defaultEnvironment": "int", "dataServices": ["postgres", "redis", "kafka"]}

    def test_alerts_names_a_yaml_file_under_infra(self):
        environment_onboarding.validate_declaration({"deployment": {**self.BASE, "alerts": "infra/alerts.yaml"}})
        environment_onboarding.validate_declaration({"deployment": {**self.BASE, "alerts": "infra/prometheus/rules.yml"}})
        for bad in ("alerts.yaml", "infra/../secrets.yaml", "/etc/passwd", "infra/alerts.json", 3):
            with self.subTest(bad), self.assertRaises(OnboardingError):
                environment_onboarding.validate_declaration({"deployment": {**self.BASE, "alerts": bad}})


    def test_version_1_declares_alerts_at_the_top_level(self):
        repository_onboarding.check_version({"version": 1, "alerts": "infra/alerts.yaml"})
        repository_onboarding.check_version({"version": 1})
        for bad in ("alerts.yaml", "infra/../secrets.yaml", "infra/alerts.json", ["infra/alerts.yaml"]):
            with self.subTest(bad), self.assertRaisesRegex(OnboardingError, "YAML file under infra/"):
                repository_onboarding.check_version({"version": 1, "alerts": bad})
        with self.assertRaisesRegex(OnboardingError, 'under "deployment"'):
            repository_onboarding.check_version({"version": 2, "alerts": "infra/alerts.yaml", "deployment": self.BASE})


class Publication(unittest.TestCase):
    def onboarding(self, root, targets):
        environments = environment_onboarding.EnvironmentOnboarding.__new__(environment_onboarding.EnvironmentOnboarding)
        environments.name = "shop"
        environments.targets = targets
        environments.checkout = mock.Mock(root=root)
        environments.onboarding = mock.Mock()
        return environments

    def test_checked_rules_are_published_and_dropped_rules_removed(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "infra").mkdir()
            (root / "infra/alerts.yaml").write_text(rule('up{namespace="apps"} == 0'))
            environments = self.onboarding(root, {"prod": {"mode": "local", "namespace": "apps"},
                                                  "int": {"mode": "remote", "namespace": "shop-int"}})
            with mock.patch.object(environment_onboarding.subprocess, "run",
                                   return_value=mock.Mock(returncode=0, stdout="SUCCESS", stderr="")) as promtool:
                environments.publish_alerts({"deployment": {"alerts": "infra/alerts.yaml"}})
            self.assertIn("promtool check rules", promtool.call_args.args[0][-1])
            self.assertIn("application: shop", promtool.call_args.kwargs["input"])
            call = environments.onboarding.kubectl.call_args
            config = call.kwargs["resource"]
            self.assertEqual(("application-alerts-shop", "infra"), (config["metadata"]["name"], config["metadata"]["namespace"]))
            self.assertEqual("true", config["metadata"]["labels"]["swirl-cloud.io/prometheus-rules"])
            self.assertIn("applications.shop.shop", config["data"]["shop.yaml"])

            with mock.patch.object(environment_onboarding.subprocess, "run",
                                   return_value=mock.Mock(returncode=1, stdout="", stderr='bad_data: unknown function "ratee"')):
                with self.assertRaisesRegex(OnboardingError, "Prometheus refuses the rules"):
                    environments.publish_alerts({"deployment": {"alerts": "infra/alerts.yaml"}})

            (root / "infra/alerts.yaml").write_text(rule('up{namespace="shop-int"} == 0'))
            with self.assertRaisesRegex(OnboardingError, "outside the application's"):
                environments.publish_alerts({"deployment": {"alerts": "infra/alerts.yaml"}})

            environments.onboarding.kubectl.reset_mock()
            environments.publish_alerts({"deployment": {}})
            self.assertEqual(("delete", "configmap", "application-alerts-shop", "-n", "infra", "--ignore-not-found"),
                             environments.onboarding.kubectl.call_args.args)

    def test_a_version_1_application_reads_only_apps(self):
        """Version 1 publishes through the same function, with the shared apps
        namespace as the application's only one."""
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "infra").mkdir()
            (root / "infra/alerts.yaml").write_text(rule('up{namespace="apps"} == 0'))
            kubectl = mock.Mock()
            with mock.patch.object(environment_onboarding.subprocess, "run",
                                   return_value=mock.Mock(returncode=0, stdout="SUCCESS", stderr="")):
                environment_onboarding.publish_application_alerts(kubectl, "shop", root, "infra/alerts.yaml", {"apps"})
            self.assertEqual("application-alerts-shop", kubectl.call_args.kwargs["resource"]["metadata"]["name"])
            (root / "infra/alerts.yaml").write_text(rule('up{namespace="apps-shop-int"} == 0'))
            with self.assertRaisesRegex(OnboardingError, "outside the application's"):
                environment_onboarding.publish_application_alerts(kubectl, "shop", root, "infra/alerts.yaml", {"apps"})
            environment_onboarding.publish_application_alerts(kubectl, "shop", root, None, {"apps"})
            self.assertEqual(("delete", "configmap", "application-alerts-shop", "-n", "infra", "--ignore-not-found"),
                             kubectl.call_args.args)

    def test_remote_only_applications_cannot_publish(self):
        environments = self.onboarding(Path("/nonexistent"), {"prod": {"mode": "remote", "namespace": "shop"}})
        with self.assertRaisesRegex(OnboardingError, "shared platform cluster"):
            environments.publish_alerts({"deployment": {"alerts": "infra/alerts.yaml"}})


class Command(unittest.TestCase):
    """scripts/publish-application-alerts.py: the onboarding step alone, for a version-1 application."""

    def setUp(self):
        import importlib.util
        import tempfile
        spec = importlib.util.spec_from_file_location("publish_alerts", ROOT / "scripts/publish-application-alerts.py")
        self.command = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.command)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "infra").mkdir()
        (self.root / "infra/alerts.yaml").write_text(rule('up{namespace="apps"} == 0'))

    def contract(self, **fields):
        (self.root / "infra/onboarding.json").write_text(json.dumps({"version": 1, **fields}))

    def run_command(self, application):
        calls = []

        def kubectl(*args, resource=None):
            calls.append((args, resource))
            return application if args[:2] == ("get", "application") else None
        with mock.patch.object(self.command, "kubectl", kubectl), \
                mock.patch.object(environment_onboarding.subprocess, "run",
                                  return_value=mock.Mock(returncode=0, stdout="SUCCESS", stderr="")):
            self.command.main(["--application", "shop", "--checkout", str(self.root)])
        return calls

    def test_it_publishes_the_declared_rules_for_apps_only(self):
        self.contract(alerts="infra/alerts.yaml")
        calls = self.run_command({"spec": {"destination": {"namespace": "apps"}}})
        resource = calls[-1][1]
        self.assertEqual("application-alerts-shop", resource["metadata"]["name"])
        self.assertIn("application: shop", resource["data"]["shop.yaml"])
        (self.root / "infra/alerts.yaml").write_text(rule('up{namespace="apps-shop-int"} == 0'))
        with self.assertRaisesRegex(OnboardingError, "outside the application's"):
            self.run_command({"spec": {"destination": {"namespace": "apps"}}})

    def test_a_contract_without_alerts_removes_them(self):
        self.contract()
        calls = self.run_command({"spec": {"destination": {"namespace": "apps"}}})
        self.assertEqual(("delete", "configmap", "application-alerts-shop", "-n", "infra", "--ignore-not-found"), calls[-1][0])

    def test_it_refuses_version_2_and_an_application_not_deployed_to_apps(self):
        self.contract(alerts="infra/alerts.yaml")
        for application in (None, {"spec": {"destination": {"namespace": "infra"}}}):
            with self.subTest(application), self.assertRaisesRegex(OnboardingError, "No Argo CD Application shop"):
                self.run_command(application)
        (self.root / "infra/onboarding.json").write_text(json.dumps({"version": 2, "alerts": "infra/alerts.yaml"}))
        with self.assertRaisesRegex(OnboardingError, 'under "deployment"'):
            self.run_command({"spec": {"destination": {"namespace": "apps"}}})


class Prometheus(unittest.TestCase):
    def test_it_loads_application_rules_from_infra_only(self):
        documents = [d for d in yaml.safe_load_all((ROOT / "k8s/platform/monitoring.yaml").read_text()) if d]
        role = next(d for d in documents if d["kind"] == "Role" and d["metadata"]["name"] == "prometheus-application-rules")
        self.assertEqual("infra", role["metadata"]["namespace"])
        self.assertEqual([{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list", "watch"]}], role["rules"])
        pod = next(d for d in documents if d["kind"] == "Deployment" and d["metadata"]["name"] == "prometheus")["spec"]["template"]["spec"]
        sidecar = next(c for c in pod["containers"] if c["name"] == "rules-sidecar")
        env = {e["name"]: e["value"] for e in sidecar["env"]}
        self.assertEqual(("swirl-cloud.io/prometheus-rules", "true", "infra"), (env["LABEL"], env["LABEL_VALUE"], env["NAMESPACE"]))
        self.assertEqual("http://127.0.0.1:9090/-/reload", env["REQ_URL"])
        config = yaml.safe_load((ROOT / "k8s/files/prometheus/prometheus.yml").read_text())
        self.assertIn("/etc/prometheus/rules.d/*.yaml", config["rule_files"])
        self.assertIn("--web.enable-lifecycle", pod["containers"][0]["args"])
        json.dumps(config)


if __name__ == "__main__":
    unittest.main()
