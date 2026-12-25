#!/usr/bin/env python3
"""Guards for the policy report: every workload of the application namespaces is
submitted as a server-side dry run with its status and managed fields removed,
policy warnings are counted per rule, and a refused dry run is reported; in
prod namespaces a Deployment or StatefulSet without a PodDisruptionBudget that
keeps a replica, or with a too short termination grace period, is reported."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("policy", ROOT / "scripts/policy-report.py")
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)
WARN = ("Warning: Validation failed for ValidatingAdmissionPolicy 'swirl-cloud-production-availability' with binding 'b': "
        "{rule}: Deployment {name}")


class PolicyReport(unittest.TestCase):
    def test_dry_runs_and_counts(self):
        submitted = []
        items = [{"kind": "Deployment", "metadata": {"name": "shop", "managedFields": [1]}, "status": {"x": 1}},
                 {"kind": "Deployment", "metadata": {"name": "api"}, "status": {}},
                 {"kind": "CronJob", "metadata": {"name": "nightly"}}]

        def kubectl(*args, stdin=None):
            if args[:2] == ("get", "namespaces"):
                production = any("application-environment=prod" in a for a in args)
                return SimpleNamespace(returncode=0, stdout="" if production else "apps-shop-prod", stderr="")
            if args[0] == "get":
                return SimpleNamespace(returncode=0, stdout=json.dumps({"items": items}), stderr="")
            item = json.loads(stdin)
            submitted.append(item)
            name = item["metadata"]["name"]
            if name == "nightly":
                return SimpleNamespace(returncode=1, stdout="", stderr="Error from server: forbidden")
            warnings = [WARN.format(rule="replicas must be 2 or more", name=name), WARN.format(rule="needs a priority class", name=name)]
            return SimpleNamespace(returncode=0, stdout="", stderr="\n".join(warnings[: 2 if name == "shop" else 1]))
        out = io.StringIO()
        with mock.patch.object(policy, "kubectl", side_effect=kubectl), mock.patch.object(sys, "argv", ["policy-report.py", "--format", "json"]), \
                contextlib.redirect_stdout(out):
            policy.main()
        report = json.loads(out.getvalue())
        self.assertEqual((3, 3), (report["workloads"], report["violating"]))
        self.assertEqual({"replicas must be 2 or more": 2, "needs a priority class": 1}, report["rules"])
        self.assertTrue(all("status" not in item and "managedFields" not in item["metadata"] for item in submitted))
        self.assertEqual("Error from server: forbidden", next(r for r in report["results"] if r["name"] == "nightly")["error"])


def workload(kind="Deployment", replicas=2, labels=None, grace=None):
    spec = {"metadata": {"labels": labels or {"app": "shop", "tier": "web"}}, "spec": {"containers": []}}
    if grace is not None:
        spec["spec"]["terminationGracePeriodSeconds"] = grace
    return {"kind": kind, "metadata": {"name": "shop"}, "spec": {"replicas": replicas, "template": spec}}


def budget(selector, **spec):
    return {"kind": "PodDisruptionBudget", "spec": {"selector": selector, **spec}}


class Availability(unittest.TestCase):
    def test_a_budget_that_keeps_a_replica_is_enough(self):
        for spec in ({"minAvailable": 1}, {"maxUnavailable": 1}, {"minAvailable": "50%"}, {"maxUnavailable": "50%"}):
            with self.subTest(spec):
                self.assertEqual([], policy.availability_findings(workload(), [budget({"matchLabels": {"app": "shop"}}, **spec)]))
        expression = {"matchExpressions": [{"key": "tier", "operator": "In", "values": ["web", "api"]}]}
        self.assertEqual([], policy.availability_findings(workload(kind="StatefulSet"), [budget(expression, minAvailable=1)]))

    def test_missing_or_useless_budgets(self):
        self.assertIn("no PodDisruptionBudget", policy.availability_findings(workload(), [])[0])
        other = budget({"matchLabels": {"app": "billing"}}, minAvailable=1)
        self.assertIn("no PodDisruptionBudget", policy.availability_findings(workload(), [other])[0])
        # An empty selector selects nothing in a PodDisruptionBudget of this API version.
        self.assertIn("no PodDisruptionBudget", policy.availability_findings(workload(), [budget({}, minAvailable=1)])[0])
        for spec in ({"minAvailable": 0}, {"maxUnavailable": 2}, {"maxUnavailable": "100%"}, {"minAvailable": "0%"}, {}):
            with self.subTest(spec):
                findings = policy.availability_findings(workload(), [budget({"matchLabels": {"app": "shop"}}, **spec)])
                self.assertEqual(["its PodDisruptionBudget lets every replica be evicted at once"], findings)
        excluded = {"matchExpressions": [{"key": "tier", "operator": "NotIn", "values": ["web"]}]}
        self.assertIn("no PodDisruptionBudget", policy.availability_findings(workload(), [budget(excluded, minAvailable=1)])[0])

    def test_grace_period_and_other_kinds(self):
        covered = [budget({"matchLabels": {"app": "shop"}}, minAvailable=1)]
        self.assertEqual([], policy.availability_findings(workload(grace=30), covered))
        self.assertIn("terminationGracePeriodSeconds is 0", policy.availability_findings(workload(grace=0), covered)[0])
        self.assertEqual([], policy.availability_findings({"kind": "CronJob", "metadata": {"name": "nightly"}, "spec": {}}, []))

    def test_only_prod_namespaces_are_checked(self):
        items = {"apps-int": [workload()], "apps": [workload()]}

        def kubectl(*args, stdin=None):
            if args[:2] == ("get", "namespaces"):
                production = any("application-environment=prod" in a for a in args)
                return SimpleNamespace(returncode=0, stdout="apps" if production else "apps-int apps", stderr="")
            if args[0] == "get" and args[1].startswith("poddisruptionbudgets"):
                return SimpleNamespace(returncode=0, stdout=json.dumps({"items": []}), stderr="")
            if args[0] == "get":
                return SimpleNamespace(returncode=0, stdout=json.dumps({"items": items[args[args.index("-n") + 1]]}), stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        out = io.StringIO()
        with mock.patch.object(policy, "kubectl", side_effect=kubectl), mock.patch.object(sys, "argv", ["policy-report.py", "--format", "json"]), \
                contextlib.redirect_stdout(out):
            policy.main()
        report = json.loads(out.getvalue())
        by_namespace = {r["namespace"]: r["violations"] for r in report["results"]}
        self.assertEqual([], by_namespace["apps-int"])
        self.assertEqual(1, len(by_namespace["apps"]))

    def test_namespace_listing_failure_exits_nonzero(self):
        def failing_kubectl(*args, stdin=None):
            return SimpleNamespace(returncode=1, stdout="", stderr="Unable to connect to the server")
        with mock.patch.object(policy, "kubectl", side_effect=failing_kubectl), \
                mock.patch.object(sys, "argv", ["policy-report.py"]):
            with self.assertRaises(SystemExit) as ctx:
                policy.main()
        self.assertIn("Unable to connect", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
