#!/usr/bin/env python3
"""The platform's admission policies, run against sample objects with
tests/cel_subset.py: every expression in the chart parses, every policy has a
binding, and the baseline and application packs admit and refuse what their
messages say."""
import copy
from pathlib import Path
import subprocess
import sys
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from cel_subset import Parser, admit  # noqa: E402

DOMAIN = "swirlit.dev"
RENDER_VALUES = (f"publicDomain={DOMAIN},internalDnsZone=internal.example.com,"
                 "gitopsRepositoryURL=https://example.com/repo.git,cloudflareAccessTeamName=example")


def chart_documents():
    for path in sorted((ROOT / "k8s").rglob("*.yaml")):
        if "templates" in path.parts or "charts" in path.parts:
            continue
        text = path.read_text().replace("__PUBLIC_DOMAIN__", DOMAIN).replace("{{", "").replace("}}", "")
        for document in yaml.safe_load_all(text):
            if isinstance(document, dict) and "kind" in document:
                yield path, document


DOCUMENTS = list(chart_documents())
POLICIES = {d["metadata"]["name"]: d for _, d in DOCUMENTS if d["kind"] in ("ValidatingAdmissionPolicy", "MutatingAdmissionPolicy")}
BINDINGS = {d["metadata"]["name"]: d for _, d in DOCUMENTS
            if d["kind"] in ("ValidatingAdmissionPolicyBinding", "MutatingAdmissionPolicyBinding")}


def expressions(policy):
    spec = policy["spec"]
    for section in ("matchConditions", "variables", "validations", "auditAnnotations"):
        for item in spec.get(section, []):
            for key in ("expression", "messageExpression", "valueExpression"):
                if key in item:
                    yield f"{section}/{item.get('name', '')}/{key}", item[key]
    # Mutations build objects (Object{...}), outside the subset: their match
    # conditions are checked, the patches by the reconcile tests.


def pod(volumes=None):
    spec = {"containers": [{"name": "app", "image": "x"}]}
    if volumes is not None:
        spec["volumes"] = volumes
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p", "namespace": "apps"}, "spec": spec}


GOOD_CONTAINER = {"name": "app", "image": f"registry.{DOMAIN}/team/shop@sha256:" + "a" * 64,
                  "resources": {"requests": {"cpu": "50m", "memory": "64Mi"}, "limits": {"memory": "128Mi"}}}
GOOD_DEPLOYMENT = {"apiVersion": "apps/v1", "kind": "Deployment",
                   "metadata": {"name": "shop", "namespace": "apps",
                                "labels": {"swirl-cloud.io/owner": "team-shop", "swirl-cloud.io/data-classification": "internal"}},
                   "spec": {"replicas": 2, "template": {"metadata": {"labels": {"app": "shop"}}, "spec": {
                       "containers": [GOOD_CONTAINER], "priorityClassName": "production",
                       "topologySpreadConstraints": [{"maxSkew": 1, "topologyKey": "kubernetes.io/hostname",
                                                      "whenUnsatisfiable": "ScheduleAnyway"}]}}}}


def changed(base, **changes):
    result = copy.deepcopy(base)
    for path, value in changes.items():
        node, keys = result, path.split("__")
        for key in keys[:-1]:
            node = node[int(key)] if isinstance(node, list) else node.setdefault(key, {})
        if value is None:
            node.pop(keys[-1], None)
        else:
            node[keys[-1]] = value
    return result


class Chart(unittest.TestCase):
    def test_every_expression_parses(self):
        self.assertGreaterEqual(len(POLICIES), 6)
        for name, policy in POLICIES.items():
            for where, expression in expressions(policy):
                with self.subTest(f"{name}: {where}"):
                    Parser(expression).parse()

    def test_every_policy_is_bound_and_every_binding_has_its_policy(self):
        bound = {binding["spec"]["policyName"] for binding in BINDINGS.values()}
        self.assertEqual(bound, set(POLICIES))
        for binding in BINDINGS.values():
            self.assertTrue(binding["spec"].get("validationActions") or binding["kind"].startswith("Mutating"), binding)

    def test_deny_bindings_fail_closed(self):
        """A Deny policy that errors must refuse, not admit (Warn/Audit packs may Ignore)."""
        for binding in BINDINGS.values():
            if "Deny" in binding["spec"].get("validationActions", []):
                with self.subTest(binding["metadata"]["name"]):
                    self.assertEqual(POLICIES[binding["spec"]["policyName"]]["spec"]["failurePolicy"], "Fail")


class Baseline(unittest.TestCase):
    def test_host_paths_are_refused_in_isolated_namespaces(self):
        policy = POLICIES["deny-hostpath-on-isolated-namespaces"]
        self.assertTrue(admit(policy, pod())[0])
        self.assertTrue(admit(policy, pod([{"name": "tmp", "emptyDir": {}}]))[0])
        self.assertFalse(admit(policy, pod([{"name": "tmp", "emptyDir": {}}, {"name": "h", "hostPath": {"path": "/"}}]))[0])
        label = f"security.{DOMAIN}/deny-hostpath"
        self.assertEqual(BINDINGS["deny-hostpath-on-isolated-namespaces"]["spec"]["matchResources"],
                         {"namespaceSelector": {"matchLabels": {label: "true"}}})
        labelled = {d["metadata"]["name"] for _, d in DOCUMENTS
                    if d["kind"] == "Namespace" and d["metadata"].get("labels", {}).get(label) == "true"}
        self.assertLessEqual({"apps", "corp", "gitlab-runners"}, labelled)
        # The host agents need the host's files; they have their own namespace.
        self.assertNotIn("host-agents", labelled)

    def test_git_repo_volumes_are_refused_everywhere(self):
        policy = POLICIES["deny-gitrepo-volumes"]
        self.assertNotIn("matchResources", BINDINGS["deny-gitrepo-volumes"]["spec"])
        self.assertTrue(admit(policy, pod())[0])
        self.assertTrue(admit(policy, pod([{"name": "tmp", "emptyDir": {}}]))[0])
        self.assertFalse(admit(policy, pod([{"name": "src", "gitRepo": {"repository": "https://example.invalid/x.git"}}]))[0])

    def test_application_workloads_cannot_claim_platform_or_system_priority_classes(self):
        name = "swirl-cloud-application-priority-classes"
        policy = POLICIES[name]
        self.assertEqual(BINDINGS[name]["spec"]["validationActions"], ["Deny"])
        self.assertEqual(BINDINGS[name]["spec"]["matchResources"],
                         {"namespaceSelector": {"matchLabels": {"swirl-cloud.io/application-workloads": "true"}}})
        self.assertTrue(admit(policy, pod())[0])
        for allowed_class in ("", "production", "preproduction", "integration"):
            with self.subTest(allowed=allowed_class):
                p = pod()
                p["spec"]["priorityClassName"] = allowed_class
                self.assertTrue(admit(policy, p)[0])
        for forbidden_class in ("platform-critical", "platform-standard", "platform-background",
                                "system-cluster-critical", "system-node-critical"):
            with self.subTest(forbidden=forbidden_class):
                p = pod()
                p["spec"]["priorityClassName"] = forbidden_class
                allowed, message = admit(policy, p)
                self.assertFalse(allowed)
                self.assertIn("platform-* or system-*", message)

    def test_external_name_services_stay_in_infra(self):
        """Traefik follows ExternalName Services, and infra admits Traefik (ADR 0036):
        elsewhere one would publish any infra service on an application host."""
        name = "swirl-cloud-no-external-name-services"
        policy = POLICIES[name]

        def service(**spec):
            return {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "s", "namespace": "apps"}, "spec": spec}

        self.assertTrue(admit(policy, service(type="ClusterIP", selector={"app": "shop"}, ports=[{"port": 80}]))[0])
        self.assertTrue(admit(policy, service(clusterIP="None", selector={"app": "shop"}))[0])
        allowed, message = admit(policy, service(type="ExternalName", externalName="prometheus.infra.svc.cluster.local"))
        self.assertFalse(allowed)
        self.assertIn("ExternalName", message)
        self.assertEqual(BINDINGS[name]["spec"]["validationActions"], ["Deny"])
        self.assertEqual(BINDINGS[name]["spec"]["matchResources"], {"namespaceSelector": {"matchExpressions": [
            {"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": ["infra"]}]}})
        rendered = subprocess.run(["helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--set", RENDER_VALUES],
                                  capture_output=True, text=True, check=True).stdout
        external = [(d["metadata"].get("namespace"), d["metadata"]["name"]) for d in yaml.safe_load_all(rendered)
                    if d and d["kind"] == "Service" and d["spec"].get("type") == "ExternalName"]
        self.assertIn(("infra", "longhorn-frontend"), external)
        self.assertEqual([s for s in external if s[0] != "infra"], [])


class ApplicationPack(unittest.TestCase):
    policy = POLICIES["swirl-cloud-application-workloads"]

    def refused(self, obj):
        allowed, message = admit(self.policy, obj)
        self.assertFalse(allowed, "admitted")
        return message

    def test_a_compliant_workload_is_admitted(self):
        self.assertEqual(admit(self.policy, GOOD_DEPLOYMENT), (True, ""))
        job = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": GOOD_DEPLOYMENT["metadata"],
               "spec": {"schedule": "@daily", "jobTemplate": {"spec": {"template": GOOD_DEPLOYMENT["spec"]["template"]}}}}
        self.assertEqual(admit(self.policy, job), (True, ""))

    def test_each_rule(self):
        image = GOOD_CONTAINER["image"]
        cases = {
            "pinned by digest": changed(GOOD_DEPLOYMENT, spec__template__spec__containers__0__image=image.split("@")[0] + ":1.0"),
            "platform Registry": changed(GOOD_DEPLOYMENT, spec__template__spec__containers__0__image="docker.io/library/nginx@sha256:" + "b" * 64),
            "request CPU and memory": changed(GOOD_DEPLOYMENT, spec__template__spec__containers__0__resources__limits=None),
            "app label": changed(GOOD_DEPLOYMENT, spec__template__metadata__labels={"name": "shop"}),
            "swirl-cloud.io/owner": changed(GOOD_DEPLOYMENT, metadata__labels={"swirl-cloud.io/owner": "team", "swirl-cloud.io/data-classification": "secret"}),
        }
        for says, obj in cases.items():
            with self.subTest(says):
                self.assertIn(says, self.refused(obj))
        with_init = changed(GOOD_DEPLOYMENT, spec__template__spec__initContainers=[{**GOOD_CONTAINER, "name": "migrate", "image": "busybox"}])
        self.assertIn("pinned by digest", self.refused(with_init))
        look_alike = changed(GOOD_DEPLOYMENT, spec__template__spec__containers__0__image=f"registry.{DOMAIN}.evil.example/x@sha256:" + "c" * 64)
        self.assertIn("platform Registry", self.refused(look_alike))


class ProductionAvailability(unittest.TestCase):
    policy = POLICIES["swirl-cloud-production-availability"]

    def test_rules(self):
        self.assertEqual(admit(self.policy, GOOD_DEPLOYMENT), (True, ""))
        self.assertEqual(admit(self.policy, changed(GOOD_DEPLOYMENT, spec__replicas=None)), (True, ""))  # an autoscaler sets it
        cases = {
            "at least two replicas": changed(GOOD_DEPLOYMENT, spec__replicas=1),
            "spread their replicas": changed(GOOD_DEPLOYMENT, spec__template__spec__topologySpreadConstraints=[]),
            "production priority class": changed(GOOD_DEPLOYMENT, spec__template__spec__priorityClassName="default"),
        }
        for says, obj in cases.items():
            with self.subTest(says):
                allowed, message = admit(self.policy, obj)
                self.assertFalse(allowed)
                self.assertIn(says, message)
        anti_affinity = changed(GOOD_DEPLOYMENT, spec__template__spec__topologySpreadConstraints=None,
                                spec__template__spec__affinity={"podAntiAffinity": {}})
        self.assertEqual(admit(self.policy, anti_affinity), (True, ""))
        self.assertEqual(BINDINGS["swirl-cloud-production-availability"]["spec"]["matchResources"],
                         {"namespaceSelector": {"matchLabels": {"swirl-cloud.io/application-environment": "prod"}}})


if __name__ == "__main__":
    unittest.main()
