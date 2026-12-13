#!/usr/bin/env python3
"""Guards for Reloader (restart on Secret or ConfigMap change): it watches only
the namespaces it lists, with rights bound in each of them and never cluster-wide,
and restarts only opted-in workloads, through a pod-template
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
        self.container = self.docs["Deployment"]["spec"]["template"]["spec"]["containers"][0]

    def test_opt_in_twice_and_annotation_restarts(self):
        container = self.docs["Deployment"]["spec"]["template"]["spec"]["containers"][0]
        self.assertFalse([a for a in container["args"] if a.startswith("--namespace-selector")])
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
        self.assertFalse([r for rule in rules for r in rule["resources"] if r == "namespaces"])

    def test_rights_are_bound_only_in_the_watched_namespaces(self):
        watched = [a.split("=", 1)[1] for a in self.container["args"] if a.startswith("--namespaces=")]
        self.assertEqual(1, len(watched), "an empty or missing --namespaces watches every namespace")
        namespaces = watched[0].split(",")
        self.assertEqual(["apps"], namespaces)
        self.assertNotIn("KUBERNETES_NAMESPACE", {e["name"] for e in self.container["env"]})
        bindings = []
        for path in sorted((ROOT / "k8s").rglob("*.yaml")):
            if "charts" in path.parts or "swirl-cloud-reloader" not in path.read_text():
                continue
            for doc in documents(path.relative_to(ROOT)):
                if isinstance(doc, dict) and doc.get("kind") in ("RoleBinding", "ClusterRoleBinding") \
                        and doc.get("roleRef", {}).get("name") == "swirl-cloud-reloader":
                    bindings.append(doc)
        self.assertEqual(["RoleBinding"], sorted({b["kind"] for b in bindings}))
        self.assertEqual(sorted(namespaces), sorted(b["metadata"]["namespace"] for b in bindings))
        for binding in bindings:
            self.assertEqual([{"kind": "ServiceAccount", "name": "reloader", "namespace": "infra"}], binding["subjects"])

    def test_the_root_application_keeps_its_restarts(self):
        application = documents("k8s/addons/swirl-cloud-application.yaml")[0]["spec"]
        self.assertIn("RespectIgnoreDifferences=true", application["syncPolicy"]["syncOptions"])
        ignored = {(rule["kind"], tuple(rule["jqPathExpressions"])) for rule in application["ignoreDifferences"]}
        for kind in ("Deployment", "StatefulSet", "DaemonSet"):
            self.assertIn((kind, (MARKER,)), ignored)

    def test_compiled_onboarded_applications_keep_reloader_restarts(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("compile_app", ROOT / "scripts/compile-app-contract.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        app_spec = mod.compile_argocd_application({"name": "shop"}, "prod", repo_url="https://git.example.com/shop.git")["spec"]
        self.assertIn("RespectIgnoreDifferences=true", app_spec["syncPolicy"]["syncOptions"])
        ignored = {(rule["kind"], tuple(rule["jqPathExpressions"])) for rule in app_spec["ignoreDifferences"]}
        for kind in ("Deployment", "StatefulSet", "DaemonSet"):
            self.assertIn((kind, (MARKER,)), ignored)


if __name__ == "__main__":
    unittest.main()
