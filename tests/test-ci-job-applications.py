#!/usr/bin/env python3
"""CI jobs on the instance runner cannot take over the cluster through Argo CD
(TODO › Bugs to fix). Every project's jobs run as gitlab-runners/gitlab-ci-job,
which may write Argo CD Applications for version-1 release jobs. The admission
policy swirl-cloud-ci-job-applications keeps those writes to one Application in
the project `default`, on this cluster's apps namespace, from a repository on the
platform GitLab; `default` itself admits nothing beyond `apps`; and the root
Application lives in its own project. The policy runs here against sample
Applications with a CEL-subset evaluator (tests/cel_subset.py)."""
import copy
from pathlib import Path
import sys
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from cel_subset import CelError, Parser, admit, evaluate  # noqa: E402

CONTEXT = {"__INTERNAL_DNS_ZONE__": "swirl.internal", "__PUBLIC_DOMAIN__": "swirlit.dev",
           "__GITLAB_GROUP_PATH__": "swirl", "__GITLAB_PROJECT_NAME__": "swirl-cloud",
           "__GITOPS_REPOSITORY_URL__": "http://gitlab.swirl.internal/swirl/swirl-cloud.git"}
CI_JOB = "system:serviceaccount:gitlab-runners:gitlab-ci-job"


def documents(path):
    text = (ROOT / path).read_text()
    for token, value in CONTEXT.items():
        text = text.replace(token, value)
    return [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]


def find(path, kind, name):
    return next(d for d in documents(path) if d["kind"] == kind and d["metadata"]["name"] == name)


POLICY = find("k8s/platform/gitlab-runner.yaml", "ValidatingAdmissionPolicy", "swirl-cloud-ci-job-applications")
BINDING = find("k8s/platform/gitlab-runner.yaml", "ValidatingAdmissionPolicyBinding", "swirl-cloud-ci-job-applications")
PROJECTS = {d["metadata"]["name"]: d for d in documents("k8s/platform/argocd-projects.yaml") if d["kind"] == "AppProject"}
RELEASE = {"metadata": {"name": "shop", "namespace": "infra"}, "spec": {
    "project": "default",
    "source": {"repoURL": "http://gitlab.swirl.internal/swirl/shop.git", "path": "infra/k8s", "targetRevision": "main"},
    "destination": {"server": "https://kubernetes.default.svc", "namespace": "apps"}}}


def changed(base=RELEASE, **changes):
    """A copy of `base` with fields replaced (a__b__c=value) or removed (None)."""
    result = copy.deepcopy(base)
    for path, value in changes.items():
        node, keys = result, path.split("__")
        for key in keys[:-1]:
            node = node.setdefault(key, {})
        if value is None:
            node.pop(keys[-1], None)
        else:
            node[keys[-1]] = value
    return result


ROOT_APPLICATION = changed(metadata__name="swirl-cloud", spec__project="swirl-cloud-platform",
                           spec__source__repoURL=CONTEXT["__GITOPS_REPOSITORY_URL__"], spec__destination__namespace="infra")
ENVIRONMENT_APPLICATION = changed(metadata__name="shop-prod", spec__project="prod", spec__destination__server=None,
                                  spec__destination__name="prod")


def matches(username):
    return all(evaluate(Parser(condition["expression"]).parse(), {"request": {"userInfo": {"username": username}}})
               for condition in POLICY["spec"]["matchConditions"])


class Policy(unittest.TestCase):
    def assertAdmitted(self, obj, old=None):
        allowed, message = admit(POLICY, obj, old)
        self.assertTrue(allowed, message)

    def assertRefused(self, obj, old=None, says=""):
        allowed, message = admit(POLICY, obj, old)
        self.assertFalse(allowed, "admitted")
        self.assertIn(says, message)

    def test_it_is_enforced_for_the_instance_runner_jobs_only(self):
        self.assertEqual(BINDING["spec"], {"policyName": "swirl-cloud-ci-job-applications", "validationActions": ["Deny"]})
        self.assertEqual(POLICY["spec"]["failurePolicy"], "Fail")
        rule = POLICY["spec"]["matchConstraints"]["resourceRules"][0]
        self.assertEqual((rule["apiGroups"], rule["resources"], sorted(rule["operations"])),
                         (["argoproj.io"], ["applications"], ["CREATE", "UPDATE"]))
        self.assertTrue(matches(CI_JOB))
        for other in ("system:serviceaccount:gitlab-runners:shop-int", "system:serviceaccount:infra:argocd-application-controller",
                      "admin"):
            self.assertFalse(matches(other), other)
        # The runner really runs jobs as that account.
        config = find("k8s/platform/gitlab-runner.yaml", "ConfigMap", "gitlab-runner-config")["data"]["config.template.toml"]
        self.assertIn('service_account = "gitlab-ci-job"', config)

    def test_a_version_1_release_still_deploys(self):
        self.assertAdmitted(RELEASE)
        self.assertAdmitted(RELEASE, RELEASE)
        self.assertAdmitted(changed(spec__source__repoURL="https://gitlab.swirlit.dev/swirl/shop.git"))
        self.assertAdmitted(changed(spec__destination__server=None, spec__destination__name="in-cluster"))
        self.assertAdmitted(changed(spec__source__targetRevision="0123456789abcdef0123456789abcdef01234567"), RELEASE)
        self.assertAdmitted(changed(spec__syncPolicy={"automated": {"prune": True, "selfHeal": True}}), RELEASE)

    def test_the_root_application_is_out_of_reach(self):
        hijacked = changed(ROOT_APPLICATION, spec__source__repoURL="http://gitlab.swirl.internal/evil/x.git")
        self.assertRefused(hijacked, ROOT_APPLICATION, "root Application")
        self.assertRefused(changed(metadata__name="swirl-cloud"), None, "root Application")
        self.assertRefused(RELEASE, ROOT_APPLICATION, "root Application")

    def test_an_existing_application_keeps_its_repository(self):
        # Another project's job cannot take over a production Application.
        self.assertRefused(changed(spec__source__repoURL="http://gitlab.swirl.internal/evil/x.git"), RELEASE, "another repository")
        self.assertRefused(changed(spec__source__repoURL="https://gitlab.swirlit.dev/swirl/shop-fork.git"), RELEASE,
                           "another repository")
        # The same repository under its other address, with or without .git, is the same.
        for url in ("https://gitlab.swirlit.dev/swirl/shop.git", "http://gitlab.swirl.internal/swirl/shop",
                    "HTTP://GITLAB.SWIRL.INTERNAL/swirl/shop.git/"):
            self.assertAdmitted(changed(spec__source__repoURL=url), RELEASE)
        # An Application created by its first release takes the repository it names.
        self.assertAdmitted(changed(spec__source__repoURL="http://gitlab.swirl.internal/swirl/new-app.git"))

    def test_only_the_project_default(self):
        self.assertRefused(changed(spec__project="swirl-cloud-platform"), None, "project default")
        self.assertRefused(changed(spec__project=None), None, "project default")
        # A version-2 environment Application belongs to its delivery accounts.
        self.assertRefused(changed(metadata__name="shop-prod"), ENVIRONMENT_APPLICATION, "outside the project default")

    def test_only_the_apps_namespace_of_this_cluster(self):
        for name, application in {
                "infra": changed(spec__destination__namespace="infra"),
                "kube-system": changed(spec__destination__namespace="kube-system"),
                "no namespace": changed(spec__destination__namespace=None),
                "remote server": changed(spec__destination__server="https://10.0.0.5:6443"),
                "server and name": changed(spec__destination__name="prod"),
                "remote cluster name": changed(spec__destination__server=None, spec__destination__name="prod")}.items():
            with self.subTest(name):
                self.assertRefused(application, None, "apps namespace")

    def test_only_application_repositories_on_the_platform_gitlab(self):
        for name, url in {
                "GitHub": "https://github.com/evil/x.git",
                "look-alike host": "http://gitlab.swirl.internal.evil.example/x.git",
                "plain HTTP to the public host": "http://gitlab.swirlit.dev/swirl/shop.git",
                "the platform repository": "http://gitlab.swirl.internal/swirl/swirl-cloud.git",
                "the platform repository on the public address": "https://gitlab.swirlit.dev/swirl/swirl-cloud.git",
                "the platform repository on the public address without .git": "https://gitlab.swirlit.dev/swirl/swirl-cloud",
                "without .git": "http://gitlab.swirl.internal/swirl/swirl-cloud",
                "upper case": "http://gitlab.swirl.internal/Swirl/Swirl-Cloud.git",
                "trailing slash": "http://gitlab.swirl.internal/swirl/swirl-cloud/",
                ".git and a trailing slash": "http://gitlab.swirl.internal/swirl/swirl-cloud.git/"}.items():
            with self.subTest(name):
                self.assertRefused(changed(spec__source__repoURL=url), None, "platform GitLab")
        self.assertRefused(changed(spec__sources=[{"repoURL": CONTEXT["__GITOPS_REPOSITORY_URL__"], "path": "k8s"}]),
                           None, "platform GitLab")
        self.assertRefused(changed(spec__source=None, spec__sources=[{"repoURL": RELEASE["spec"]["source"]["repoURL"]}]),
                           None, "platform GitLab")


class Projects(unittest.TestCase):
    def test_the_root_application_has_its_own_project(self):
        application = yaml.safe_load((ROOT / "k8s/addons/swirl-cloud-application.yaml").read_text())
        self.assertEqual(application["spec"]["project"], "swirl-cloud-platform")
        platform = PROJECTS["swirl-cloud-platform"]["spec"]
        self.assertEqual(platform["sourceRepos"], [CONTEXT["__GITOPS_REPOSITORY_URL__"]])

    def test_default_admits_nothing_beyond_apps(self):
        default = PROJECTS["default"]["spec"]
        self.assertEqual(default["destinations"], [{"server": "https://kubernetes.default.svc", "namespace": "apps"}])
        self.assertEqual(default["clusterResourceWhitelist"], [])
        self.assertNotIn("clusterResourceBlacklist", default)
        self.assertNotIn("namespaceResourceWhitelist", default)
        blocked = {(item["group"], item["kind"]) for item in default["namespaceResourceBlacklist"]}
        self.assertLessEqual({("rbac.authorization.k8s.io", "*"), ("external-secrets.io", "SecretStore"),
                              ("external-secrets.io", "PushSecret")}, blocked)
        self.assertEqual(default["sourceRepos"], [
            "http://gitlab.swirl.internal/**",
            "https://gitlab.swirlit.dev/**",
            "!" + CONTEXT["__GITOPS_REPOSITORY_URL__"],
            "!http://gitlab.swirl.internal/swirl/swirl-cloud",
            "!http://gitlab.swirl.internal/swirl/swirl-cloud.git",
            "!https://gitlab.swirlit.dev/swirl/swirl-cloud",
            "!https://gitlab.swirlit.dev/swirl/swirl-cloud.git",
        ])

    def test_the_root_application_leaves_default_before_it_narrows(self):
        def wave(document):
            return int(document["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-wave", "0"))
        application = yaml.safe_load((ROOT / "k8s/addons/swirl-cloud-application.yaml").read_text())
        self.assertLess(wave(PROJECTS["swirl-cloud-platform"]), wave(application))
        self.assertLess(wave(application), wave(PROJECTS["default"]))
        # No other Application of the chart sits in a project that does not exist.
        for path in sorted((ROOT / "k8s").rglob("*.yaml")):
            if "templates" in path.parts or "charts" in path.parts:
                continue
            for document in yaml.safe_load_all(path.read_text().replace("{{", "").replace("}}", "")):
                if isinstance(document, dict) and document.get("kind") == "Application":
                    self.assertIn(document["spec"]["project"], PROJECTS, path)


class Evaluator(unittest.TestCase):
    def test_it_reads_like_cel(self):
        def run(expression, **scope):
            return evaluate(Parser(expression).parse(), scope)
        self.assertTrue(run("!has(a.b) && has(a.c)", a={"c": 1}))
        self.assertEqual(run("x.endsWith('.git') ? x.substring(0, size(x) - 4) : x", x="r.git"), "r")
        self.assertTrue(run("a == 'x' || b.c == 1", a="x", b={}))
        self.assertTrue(run("'b' in ['a', 'b'] && 1 + 2 >= 3"))
        self.assertTrue(run("o == null", o=None))
        with self.assertRaises(CelError):
            run("a.missing == 1", a={})
        self.assertTrue(run("a.all(x, x > 1) && a.exists(x, x == 3) && !a.exists(x, x == 4)", a=[2, 3]))
        self.assertEqual(run("a.filter(x, x > 2).map(x, x + 1)", a=[2, 3]), [4])
        with self.assertRaises(CelError):
            run("a.all(x, x > 1)", a="text")
        with self.assertRaises(CelError):
            run("a.reverse()", a=[])


if __name__ == "__main__":
    unittest.main()
