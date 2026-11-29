#!/usr/bin/env python3
"""Guards for Reloader (restart on Secret or ConfigMap change): it watches only
opted-in namespaces and restarts only opted-in workloads, through a pod-template
annotation that the root Application ignores (so self-heal does not revert it and
restart the pods again); its role reads Secrets but never writes them, touches no
RBAC and no pods, and its image is pinned."""
from pathlib import Path
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
MARKER = '.spec.template.metadata.annotations."reloader.stakater.com/last-reloaded-from"'


def documents(path):
    return [d for d in yaml.safe_load_all((ROOT / path).read_text()) if d]


class Reloader(unittest.TestCase):
    def setUp(self):
        self.docs = {d["kind"]: d for d in documents("k8s/platform/reloader.yaml")}

    def test_opt_in_twice_and_annotation_restarts(self):
        container = self.docs["Deployment"]["spec"]["template"]["spec"]["containers"][0]
        self.assertIn("--namespace-selector=swirl-cloud.io/reloader=enabled", container["args"])
        self.assertIn("--auto-reload-all=false", container["args"])
        self.assertIn("--reload-strategy=annotations", container["args"])
        self.assertRegex(container["image"], r"^docker\.io/stakater/reloader:v[\d.]+@sha256:[0-9a-f]{64}$")
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])

    def test_the_role_reads_secrets_and_writes_only_workloads(self):
        rules = self.docs["ClusterRole"]["rules"]
        for rule in rules:
            self.assertNotIn("*", rule["verbs"] + rule["resources"] + rule["apiGroups"])
            self.assertNotIn("rbac.authorization.k8s.io", rule["apiGroups"])
            self.assertFalse({"pods", "pods/exec", "serviceaccounts/token"} & set(rule["resources"]))
            if {"secrets", "configmaps"} & set(rule["resources"]):
                self.assertEqual({"list", "get", "watch"}, set(rule["verbs"]))
        writes = {r for rule in rules if {"update", "patch"} & set(rule["verbs"]) for r in rule["resources"]}
        self.assertEqual({"deployments", "daemonsets", "statefulsets", "events"}, writes)
        binding = self.docs["ClusterRoleBinding"]
        self.assertEqual([{"kind": "ServiceAccount", "name": "reloader", "namespace": "infra"}], binding["subjects"])

    def test_the_root_application_keeps_its_restarts(self):
        application = documents("k8s/addons/swirl-cloud-application.yaml")[0]["spec"]
        self.assertIn("RespectIgnoreDifferences=true", application["syncPolicy"]["syncOptions"])
        ignored = {(rule["kind"], tuple(rule["jqPathExpressions"])) for rule in application["ignoreDifferences"]}
        for kind in ("Deployment", "StatefulSet", "DaemonSet"):
            self.assertIn((kind, (MARKER,)), ignored)

    def test_nothing_is_opted_in_by_the_chart_yet(self):
        for path in sorted((ROOT / "k8s").rglob("*.yaml")):
            if path.name in ("reloader.yaml", "swirl-cloud-application.yaml") or "charts" in path.parts:
                continue
            text = path.read_text()
            self.assertNotIn("swirl-cloud.io/reloader: enabled", text, path)


if __name__ == "__main__":
    unittest.main()
