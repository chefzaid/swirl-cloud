#!/usr/bin/env python3
"""A version-1 application's bootstrap files (infra/onboarding.json "bootstrap")
are applied with the operator's credentials, so they may only add to the shared
apps namespace: nothing in infra, where the vault-backend store reads every
platform credential; a Role only reading configuration, finding peers, recording
events or holding a lease; a RoleBinding only to such a Role and to service
accounts in apps; the apps namespace with no labels."""
from pathlib import Path
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts/lib"))
from repository_onboarding import OnboardingError, bootstrap_resources  # noqa: E402

RBAC = "rbac.authorization.k8s.io/v1"
ROLE = {"apiVersion": RBAC, "kind": "Role", "metadata": {"name": "shop-reader"},
        "rules": [{"apiGroups": [""], "resources": ["configmaps", "pods"], "verbs": ["get", "list", "watch"]},
                  {"apiGroups": ["coordination.k8s.io"], "resources": ["leases"], "verbs": ["get", "update"],
                   "resourceNames": ["shop-leader"]}]}
BINDING = {"apiVersion": RBAC, "kind": "RoleBinding", "metadata": {"name": "shop-reader", "namespace": "apps"},
           "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "shop-reader"},
           "subjects": [{"kind": "ServiceAccount", "name": "shop", "namespace": "apps"}]}
SECRET = {"apiVersion": "external-secrets.io/v1", "kind": "ExternalSecret", "metadata": {"name": "shop-mail"},
          "spec": {"secretStoreRef": {"name": "vault-backend", "kind": "ClusterSecretStore"},
                   "data": [{"secretKey": "password", "remoteRef": {"key": "apps/shop/mail", "property": "password"}}]}}
NAMESPACE = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "apps"}}


def load(*documents):
    with tempfile.TemporaryDirectory() as directory:
        Path(directory, "infra").mkdir()
        Path(directory, "infra/bootstrap.yaml").write_text(yaml.safe_dump_all(documents))
        return bootstrap_resources(Path(directory), {"bootstrap": ["infra/bootstrap.yaml"]})


def changed(resource, path, value):
    copy = yaml.safe_load(yaml.safe_dump(resource))
    target = copy
    for key in path[:-1]:
        target = target[key]
    if value is None:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return copy


class Bootstrap(unittest.TestCase):
    def test_an_application_role_binding_and_secret_in_apps_are_applied(self):
        resources = load(NAMESPACE, ROLE, BINDING, SECRET)
        self.assertEqual(["Namespace", "Role", "RoleBinding", "ExternalSecret"], [r["kind"] for r in resources])
        self.assertEqual({"apps"}, {r["metadata"]["namespace"] for r in resources[1:]})
        self.assertNotIn("namespace", resources[0]["metadata"])

    def test_nothing_goes_to_infra_or_another_namespace(self):
        for kind in (ROLE, SECRET):
            for namespace in ("infra", "kube-system", "corp"):
                resource = changed(kind, ["metadata", "namespace"], namespace)
                with self.subTest(kind=kind["kind"], namespace=namespace), self.assertRaisesRegex(OnboardingError, "stay in apps"):
                    load(resource)
        binding = changed(BINDING, ["metadata", "namespace"], "infra")
        with self.assertRaisesRegex(OnboardingError, "stay in apps"):
            load(ROLE, binding)

    def test_other_kinds_and_api_groups_are_refused(self):
        for resource in ({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "x"}},
                         {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "x"}},
                         {"apiVersion": RBAC, "kind": "ClusterRoleBinding", "metadata": {"name": "x"}},
                         ["not", "a", "resource"]):
            with self.subTest(resource=resource), self.assertRaisesRegex(OnboardingError, "may only contain"):
                load(resource)
        role = changed(ROLE, ["apiVersion"], "example.com/v1")
        with self.assertRaisesRegex(OnboardingError, "must use rbac.authorization.k8s.io/v1"):
            load(role)
        role = changed(ROLE, ["metadata", "name"], "../x")
        with self.assertRaisesRegex(OnboardingError, "valid metadata.name"):
            load(role)

    def test_the_namespace_is_apps_without_labels(self):
        for resource in (changed(NAMESPACE, ["metadata", "name"], "infra"),
                         changed(NAMESPACE, ["metadata", "labels"], {"pod-security.kubernetes.io/enforce": "privileged"}),
                         changed(NAMESPACE, ["metadata", "annotations"], {"x": "y"}),
                         changed(NAMESPACE, ["spec"], {"finalizers": []})):
            with self.subTest(resource=resource), self.assertRaisesRegex(OnboardingError, "only create the apps namespace"):
                load(resource)

    def test_a_role_only_grants_what_an_application_needs(self):
        refused = [([""], ["secrets"], ["get"]), ([""], ["secrets"], ["list"]), ([""], ["pods/exec"], ["create"]),
                   ([""], ["pods/portforward"], ["create"]), ([""], ["serviceaccounts/token"], ["create"]),
                   ([""], ["pods"], ["create"]), ([""], ["configmaps"], ["update"]), (["apps"], ["deployments"], ["patch"]),
                   (["rbac.authorization.k8s.io"], ["roles"], ["escalate"]), (["rbac.authorization.k8s.io"], ["rolebindings"], ["create"]),
                   (["*"], ["configmaps"], ["get"]), ([""], ["*"], ["get"]), ([""], ["configmaps"], ["*"]),
                   (["external-secrets.io"], ["externalsecrets"], ["create"]), ([""], ["serviceaccounts"], ["impersonate"])]
        for groups, resources, verbs in refused:
            role = changed(ROLE, ["rules"], [{"apiGroups": groups, "resources": resources, "verbs": verbs}])
            with self.subTest(groups=groups, resources=resources, verbs=verbs), self.assertRaisesRegex(OnboardingError, "may not grant"):
                load(role)

    def test_role_rules_are_explicit(self):
        for rules in (None, "x", [{"apiGroups": [""], "resources": ["pods"]}], [{"resources": ["pods"], "verbs": ["get"]}],
                      [{"apiGroups": [""], "resources": [], "verbs": ["get"]}],
                      [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"], "nonResourceURLs": ["/metrics"]}],
                      [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"], "resourceNames": "x"}]):
            role = changed(ROLE, ["rules"], rules)
            with self.subTest(rules=rules), self.assertRaises(OnboardingError):
                load(role)
        role = changed(ROLE, ["aggregationRule"], {"clusterRoleSelectors": []})
        with self.assertRaisesRegex(OnboardingError, "only list rules"):
            load(role)

    def test_a_binding_grants_only_a_role_of_the_same_bootstrap(self):
        for ref in ({"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
                    {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "admin"},
                    {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "platform-role"},
                    {"kind": "Role", "name": "shop-reader"}):
            binding = changed(BINDING, ["roleRef"], ref)
            with self.subTest(ref=ref), self.assertRaisesRegex(OnboardingError, "declared in the same bootstrap"):
                load(ROLE, binding)
        with self.assertRaisesRegex(OnboardingError, "declared in the same bootstrap"):
            load(BINDING)

    def test_a_binding_names_only_service_accounts_in_apps(self):
        for subjects in ([{"kind": "Group", "name": "system:serviceaccounts", "apiGroup": "rbac.authorization.k8s.io"}],
                         [{"kind": "User", "name": "admin", "apiGroup": "rbac.authorization.k8s.io"}],
                         [{"kind": "User", "name": "alice"}],
                         [{"kind": "ServiceAccount", "name": "argocd-server", "namespace": "infra"}],
                         [{"kind": "ServiceAccount", "name": "Bad Name", "namespace": "apps"}], [], None):
            binding = changed(BINDING, ["subjects"], subjects)
            with self.subTest(subjects=subjects), self.assertRaises(OnboardingError):
                load(ROLE, binding)

    def test_a_pipeline_may_watch_its_own_rollout(self):
        """The Swirl Website's pipeline reads its own Deployment through the instance
        runner's job account: a reading Role may be bound to it, nothing more."""
        watch = {"apiVersion": RBAC, "kind": "Role", "metadata": {"name": "web-observer"},
                 "rules": [{"apiGroups": ["apps"], "resources": ["deployments"], "resourceNames": ["web"],
                            "verbs": ["get", "list", "watch"]}]}
        ci = {"kind": "ServiceAccount", "name": "gitlab-ci-job", "namespace": "gitlab-runners"}
        bind = changed(changed(BINDING, ["roleRef", "name"], "web-observer"), ["subjects"], [ci])
        self.assertEqual(["Role", "RoleBinding"], [r["kind"] for r in load(watch, bind)])
        binding = changed(BINDING, ["subjects"], [ci])
        with self.assertRaisesRegex(OnboardingError, "only be bound to a Role that reads"):
            load(ROLE, binding)  # ROLE may update leases
        for subject in ({**ci, "name": "gitlab-runner-manager"}, {**ci, "namespace": "gitlab-runners-7"}):
            binding = changed(bind, ["subjects"], [subject])
            with self.subTest(subject=subject), self.assertRaisesRegex(OnboardingError, "service accounts in apps"):
                load(watch, binding)
        role = changed(watch, ["rules", 0, "verbs"], ["patch"])
        with self.assertRaisesRegex(OnboardingError, "may not grant"):
            load(role)

    def test_a_repository_credential_in_infra_points_at_onboarding(self):
        secret = changed(SECRET, ["metadata", "namespace"], "infra")
        with self.assertRaisesRegex(OnboardingError, "creates the Argo CD repository credential itself"):
            load(secret)

    def test_invalid_yaml_is_a_clear_error(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "b.yaml").write_text("kind: [\n")
            with self.assertRaisesRegex(OnboardingError, "not valid YAML"):
                bootstrap_resources(Path(directory), {"bootstrap": ["b.yaml"]})


if __name__ == "__main__":
    unittest.main()
