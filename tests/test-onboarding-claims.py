#!/usr/bin/env python3
"""A repository cannot borrow another application's name or objects
(scripts/lib/repository_onboarding.py, onboarding_services.py). Before anything
is written, onboarding refuses a name whose Argo CD Application, bare (version 1)
or for any registered environment (version 2), deploys another repository; a
version-1 bootstrap object marked for, or deployed by, another application in
the shared apps namespace is refused instead of overwritten, and each one it
applies is marked with its application; and a registry credential that another
GitLab project wrote is never replaced."""
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts/lib"))
from repository_onboarding import Onboarding, OnboardingError  # noqa: E402
from onboarding_services import ServiceError, Services  # noqa: E402

PROJECT = {"path_with_namespace": "team/shop"}
CONTEXT = {"GITLAB_REPOSITORY_URL": "http://gitlab.internal.example/team/shop.git"}
OURS = "http://gitlab.internal.example/team/shop.git"
THEIRS = "http://gitlab.internal.example/team/other.git"


def application(url=OURS, sources=None, path=None):
    spec = {"source": {"repoURL": url}} if sources is None else {"sources": [{"repoURL": u} for u in sources]}
    if path:
        for source in [spec.get("source")] + spec.get("sources", []):
            if source:
                source["path"] = path
    return {"metadata": {"name": "x"}, "spec": spec}


def onboarding(objects, environments=("int", "uat", "prod")):
    applied = []
    def kubectl(*arguments, resource=None):
        if arguments[0] == "apply":
            applied.append(resource)
            return None
        if arguments[:2] == ("get", "configmap"):
            return {"data": {"environments.json": json.dumps({"environments": {e: {} for e in environments}})}} \
                if environments is not None else None
        return objects.get((arguments[1], arguments[2]))
    runner = SimpleNamespace(gitlab=None, kubectl=kubectl, public_url="https://gitlab.example.com")
    manager = Onboarding(runner)
    return manager, applied


class NameClaim(unittest.TestCase):
    def test_a_name_of_another_repository_is_refused_under_every_scheme(self):
        for held in ("shop", "shop-int", "shop-prod"):
            with self.subTest(held=held):
                environment = held.split("-")[1] if "-" in held else None
                manager, _ = onboarding({("application", held): application(
                    THEIRS, path=f"infra/environments/{environment}" if environment else None)})
                with self.assertRaisesRegex(OnboardingError, "belongs to another repository \\(" + held):
                    manager.check_name_claim("shop", CONTEXT, PROJECT)
        manager, _ = onboarding({("application", "shop-uat"): application(sources=[OURS, THEIRS], path="infra/environments/uat")})
        with self.assertRaisesRegex(OnboardingError, "shop-uat"):
            manager.check_name_claim("shop", CONTEXT, PROJECT)
        manager, _ = onboarding({("application", "shop"): {"metadata": {}, "spec": {}}})
        with self.assertRaises(OnboardingError):
            manager.check_name_claim("shop", CONTEXT, PROJECT)

    def test_its_own_applications_and_unrelated_names_pass(self):
        ours = {("application", name): application(url) for name, url in (
            ("shop", OURS), ("shop-int", OURS), ("shop-prod", "https://gitlab.example.com/team/shop"),
            ("shop-admin", THEIRS), ("shop-staging", THEIRS))}
        manager, _ = onboarding(ours)
        manager.check_name_claim("shop", CONTEXT, PROJECT)
        # An unrelated application merely named shop-prod (not an environment Application) is not shop's.
        manager, _ = onboarding({("application", "shop-prod"): application(THEIRS, path="k8s")})
        manager.check_name_claim("shop", CONTEXT, PROJECT)
        manager, _ = onboarding({("application", "shop-int"): application(THEIRS)}, environments=None)
        manager.check_name_claim("shop", CONTEXT, PROJECT)


SECRET = {"apiVersion": "external-secrets.io/v1", "kind": "ExternalSecret", "metadata": {"name": "shop-mail"},
          "spec": {"secretStoreRef": {"name": "vault-backend", "kind": "ClusterSecretStore"},
                   "data": [{"secretKey": "password", "remoteRef": {"key": "apps/shop/mail", "property": "password"}}]}}


class Bootstrap(unittest.TestCase):
    def run_bootstrap(self, objects, documents=(SECRET,)):
        manager, applied = onboarding(objects)
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "b.yaml").write_text(yaml.safe_dump_all(list(documents)))
            manager.bootstrap(Path(directory), {"bootstrap": ["b.yaml"]}, "shop")
        return applied

    def test_new_and_own_objects_are_applied_and_marked(self):
        for existing in ({}, {("externalsecret", "shop-mail"): {"metadata": {"annotations": {
                "swirl-cloud.io/onboarding-application": "shop", "argocd.argoproj.io/tracking-id": "shop:x/y:apps/z"}}}}):
            applied = self.run_bootstrap(existing)
            self.assertEqual("shop", applied[0]["metadata"]["annotations"]["swirl-cloud.io/onboarding-application"])

    def test_another_applications_object_is_refused_and_nothing_applied(self):
        for metadata in ({"annotations": {"swirl-cloud.io/onboarding-application": "other"}},
                         {"annotations": {"argocd.argoproj.io/tracking-id": "other:external-secrets.io/ExternalSecret:apps/shop-mail"}},
                         {"labels": {"argocd.argoproj.io/instance": "other"}}):
            with self.subTest(metadata=metadata):
                manager, applied = onboarding({("externalsecret", "shop-mail"): {"metadata": metadata}})
                with tempfile.TemporaryDirectory() as directory:
                    role = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "a"},
                            "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}]}
                    Path(directory, "b.yaml").write_text(yaml.safe_dump_all([role, SECRET]))
                    with self.assertRaisesRegex(OnboardingError, "belongs to another application"):
                        manager.bootstrap(Path(directory), {"bootstrap": ["b.yaml"]}, "shop")
                self.assertEqual([], applied)

    def test_external_secrets_read_only_their_own_application(self):
        def changed(**spec):
            return {**SECRET, "spec": {**SECRET["spec"], **spec}}
        for document in (changed(data=[{"secretKey": "p", "remoteRef": {"key": "apps/other/mail"}}]),
                         changed(data=[{"secretKey": "p", "remoteRef": {"key": "apps/shop/../other/mail"}}]),
                         changed(data=[{"secretKey": "p", "remoteRef": {"key": "apps/shopping/mail"}}]),
                         changed(data=[{"secretKey": "p", "remoteRef": {"key": "apps/shop/mail"},
                                        "sourceRef": {"storeRef": {"name": "vault-backend"}}}]),
                         changed(dataFrom=[{"find": {"path": "apps"}}]),
                         changed(dataFrom=[{"extract": {"key": "apps/other/mail"}}]),
                         changed(secretStoreRef={"name": "other-store", "kind": "ClusterSecretStore"})):
            with self.subTest(spec=document["spec"]), self.assertRaisesRegex(OnboardingError, "may only read apps/shop/"):
                self.run_bootstrap({}, [document])
        self.run_bootstrap({}, [changed(dataFrom=[{"extract": {"key": "apps/shop/mail"}}])])


class RegistryOwner(unittest.TestCase):
    def services(self):
        gitlab = SimpleNamespace(calls=[])
        def call(method, path, data=None):
            gitlab.calls.append((method, path))
            if method == "POST":
                return {"id": 9, "username": "gitlab+deploy-token-9", "token": "new"}
            return []
        gitlab.call = call
        services = Services(gitlab, None, {"APPLICATION_NAME": "shop", "GITLAB_PROJECT_ID": "7", "GITLAB_PROJECT_PATH": "team/shop",
                                           "REGISTRY_HOST": "registry.example.com"})
        return services, gitlab

    def vault(self, stored):
        writes = []
        state = {"data": dict(stored), "version": 1 if stored else 0}
        def kv_get(_api, _path):
            return dict(state["data"]), state["version"]
        def kv_write(_api, _path, data, _version):
            writes.append(data)
            state["data"], state["version"] = dict(data), state["version"] + 1
        return kv_get, kv_write, writes

    def run_registry(self, stored, valid):
        services, gitlab = self.services()
        kv_get, kv_write, writes = self.vault(stored)
        with patch.object(Services, "_kv_get", staticmethod(kv_get)), patch.object(Services, "_kv_write", staticmethod(kv_write)), \
                patch.object(Services, "_registry_valid", lambda _self, value, _tokens: valid(value)):
            result = services._registry(None, "apps/shop/registry")
        return result, writes, gitlab.calls

    def test_another_projects_credential_is_never_replaced(self):
        services, gitlab = self.services()
        kv_get, kv_write, writes = self.vault({"username": "u", "password": "p", "gitlab_project": "8"})
        with patch.object(Services, "_kv_get", staticmethod(kv_get)), patch.object(Services, "_kv_write", staticmethod(kv_write)):
            with self.assertRaisesRegex(ServiceError, "belongs to another GitLab project"):
                services._registry(None, "apps/shop/registry")
        self.assertEqual([], writes)
        self.assertEqual([], [c for c in gitlab.calls if c[0] == "POST"])

    def test_writes_record_the_project(self):
        _, writes, _ = self.run_registry({"username": "u", "password": "p", "registry": "registry.example.com"}, lambda _v: True)
        self.assertEqual("7", writes[0]["gitlab_project"])
        _, writes, _ = self.run_registry({}, lambda value: value.get("password") == "new")
        self.assertEqual("7", writes[0]["gitlab_project"])
        result, writes, _ = self.run_registry({"username": "u", "password": "p", "registry": "registry.example.com",
                                               "gitlab_project": "7"}, lambda _v: True)
        self.assertEqual(("retained", []), (result, writes))


class DurableClaim(unittest.TestCase):
    """apps/<name>/owner records the GitLab project holding a name, so a name
    whose Applications do not exist yet still cannot be borrowed."""
    def claim(self, stored, conflicts=0):
        from contextlib import contextmanager
        from onboarding_services import HTTPFailure
        services = Services(None, None, {"APPLICATION_NAME": "shop", "GITLAB_PROJECT_ID": "7", "GITLAB_PROJECT_PATH": "team/shop"})
        state = {"data": dict(stored), "version": 1 if stored else 0, "conflicts": conflicts}
        writes = []
        def kv_get(_api, path):
            self.assertEqual("apps/shop/owner", path)
            return dict(state["data"]), state["version"]
        def kv_write(_api, _path, data, version):
            if state["conflicts"]:
                state["conflicts"] -= 1
                raise HTTPFailure(400, cas=True)
            writes.append((data, version))
            state["data"], state["version"] = dict(data), state["version"] + 1
        @contextmanager
        def vault(_self):
            yield None
        with patch.object(Services, "_vault", vault), patch.object(Services, "_kv_get", staticmethod(kv_get)), \
                patch.object(Services, "_kv_write", staticmethod(kv_write)):
            return services.claim_name(), writes

    def test_a_free_name_is_claimed_with_compare_and_set(self):
        result, writes = self.claim({})
        self.assertEqual("claimed", result)
        self.assertEqual([({"gitlab_project": "7", "gitlab_project_path": "team/shop"}, 0)], writes)
        self.assertEqual("claimed", self.claim({}, conflicts=1)[0])

    def test_the_holder_passes_and_another_project_is_refused(self):
        self.assertEqual(("held", []), self.claim({"gitlab_project": "7", "gitlab_project_path": "team/shop"}))
        with self.assertRaisesRegex(ServiceError, "belongs to another GitLab project \\(team/other\\)"):
            self.claim({"gitlab_project": "8", "gitlab_project_path": "team/other"})

    def test_onboarding_claims_the_name_before_any_shared_write(self):
        source = (ROOT / "scripts/lib/repository_onboarding.py").read_text()
        claim = source.index("services.claim_name()")
        for later in ("services.provision(", "self.repository_credentials(", "self.bootstrap(", "configure_delivery()", "publish_dns("):
            self.assertLess(claim, source.index(later), later)
        self.assertLess(source.index("services.preflight("), claim)


if __name__ == "__main__":
    unittest.main()
