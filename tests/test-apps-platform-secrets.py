#!/usr/bin/env python3
"""Production applications in apps cannot read the platform's secrets (TODO ›
Bugs to fix). The ClusterSecretStore vault-backend reads infra/* and admits the
namespace apps; the admission policy swirl-cloud-apps-platform-secrets keeps an
ExternalSecret in apps on that store to application paths. Runs the policy
against sample ExternalSecrets with tests/cel_subset.py."""
import copy
from pathlib import Path
import re
import sys
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from cel_subset import admit, matches  # noqa: E402

DOCUMENTS = [d for d in yaml.safe_load_all((ROOT / "k8s/platform/vault.yaml").read_text()) if isinstance(d, dict)]


def find(kind, name, namespace=None):
    return next(d for d in DOCUMENTS if d["kind"] == kind and d["metadata"]["name"] == name
                and d["metadata"].get("namespace") == namespace)


POLICY = find("ValidatingAdmissionPolicy", "swirl-cloud-apps-platform-secrets")
BINDING = find("ValidatingAdmissionPolicyBinding", "swirl-cloud-apps-platform-secrets")
CORP_POLICY = find("ValidatingAdmissionPolicy", "swirl-cloud-corp-platform-secrets")
CORP_BINDING = find("ValidatingAdmissionPolicyBinding", "swirl-cloud-corp-platform-secrets")
STORE = {"name": "vault-backend", "kind": "ClusterSecretStore"}


def external_secret(data=None, data_from=None, store=STORE, name="shop-runtime", owner="shop", annotations=None):
    spec = {"refreshInterval": "1h", "target": {"name": name}}
    if store:
        spec["secretStoreRef"] = store
    if data is not None:
        spec["data"] = data
    if data_from is not None:
        spec["dataFrom"] = data_from
    if annotations is None:
        annotations = {"argocd.argoproj.io/tracking-id": f"{owner}:external-secrets.io/ExternalSecret:apps/{name}"} if owner else {}
    return {"apiVersion": "external-secrets.io/v1", "kind": "ExternalSecret",
            "metadata": {"name": name, "namespace": "apps", "annotations": annotations}, "spec": spec}


def entry(key, prop="password", **extra):
    return {"secretKey": "VALUE", "remoteRef": {"key": key, "property": prop}, **extra}


class Policy(unittest.TestCase):
    def assertAdmitted(self, obj):
        allowed, message = admit(POLICY, obj)
        self.assertTrue(allowed, message)

    def assertRefused(self, obj, says=""):
        allowed, message = admit(POLICY, obj)
        self.assertFalse(allowed, "admitted")
        self.assertIn(says, message)

    def test_it_is_enforced_in_apps(self):
        self.assertEqual(BINDING["spec"]["validationActions"], ["Deny"])
        self.assertEqual(BINDING["spec"]["matchResources"], {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "apps"}}})
        self.assertEqual(POLICY["spec"]["failurePolicy"], "Fail")
        rule = POLICY["spec"]["matchConstraints"]["resourceRules"][0]
        self.assertEqual((rule["apiGroups"], rule["resources"], sorted(rule["operations"])),
                         (["external-secrets.io"], ["externalsecrets"], ["CREATE", "UPDATE"]))
        # Whoever writes it, Argo CD included: the one condition skips only deletions.
        self.assertEqual(POLICY["spec"]["matchConditions"],
                         [{"name": "not-being-deleted", "expression": "!has(object.metadata.deletionTimestamp)"}])
        store = find("ClusterSecretStore", "vault-backend")
        self.assertIn("apps", store["spec"]["conditions"][0]["namespaces"])

    def test_application_paths_still_sync(self):
        self.assertAdmitted(external_secret([entry("apps/shop/prod/database"), entry("apps/shop/registry", "token")]))
        self.assertAdmitted(external_secret(data_from=[{"extract": {"key": "apps/shop/runtime"}}]))
        self.assertAdmitted(external_secret([entry("apps/catalog/runtime", "SIGNING_KEY")],
                                            [{"extract": {"key": "apps/catalog/odoo"}}], owner="catalog"))

    def test_an_application_reads_only_its_own_paths(self):
        """Version-1 applications share apps and this store: each reads only
        apps/<its Argo CD Application>/..., or for an untracked bootstrap object the
        application onboarding marked it with."""
        for owner, data, data_from in (("shop", [entry("apps/catalog/runtime")], None),
                                       ("shop", None, [{"extract": {"key": "apps/catalog/odoo"}}]),
                                       ("shop", [entry("apps/shop/runtime"), entry("apps/shopping/runtime")], None),
                                       ("shop", [entry("apps/shop-admin/runtime")], None),
                                       (None, [entry("apps/shop/runtime")], None)):
            with self.subTest(owner=owner, data=data, data_from=data_from):
                self.assertRefused(external_secret(data, data_from, owner=owner), "their own application")
        marked = {"swirl-cloud.io/onboarding-application": "shop"}
        self.assertAdmitted(external_secret([entry("apps/shop/runtime")], annotations=marked))
        self.assertRefused(external_secret([entry("apps/catalog/runtime")], annotations=marked), "apps/shop/")
        # Argo CD's tracking wins over a mark the manifest set itself.
        both = {**marked, "argocd.argoproj.io/tracking-id": "catalog:external-secrets.io/ExternalSecret:apps/x"}
        self.assertRefused(external_secret([entry("apps/shop/runtime")], annotations=both), "apps/catalog/")

    def test_platform_credentials_are_refused(self):
        for key in ("infra/postgres", "infra/keycloak", "infra/gitlab", "platform/evidence-signing", "secret/infra/postgres",
                    "/infra/postgres", "apps/../infra/postgres", "apps/shop/../../infra/postgres", "apps", "apps/",
                    "apps//shop", "Apps/shop", " apps/shop"):
            with self.subTest(key):
                self.assertRefused(external_secret([entry(key)]), "application paths")
                self.assertRefused(external_secret(data_from=[{"extract": {"key": key}}]), "application paths")
        self.assertRefused(external_secret([entry("apps/shop/runtime"), entry("infra/postgres")]), "application paths")

    def test_searches_and_rerouted_entries_are_refused(self):
        self.assertRefused(external_secret(data_from=[{"find": {"path": "infra", "name": {"regexp": ".*"}}}]), "application paths")
        self.assertRefused(external_secret(data_from=[{"find": {"name": {"regexp": ".*"}}, "extract": {"key": "apps/shop/x"}}]),
                           "application paths")
        rerouted = {"storeRef": {"name": "vault-backend", "kind": "ClusterSecretStore"}}
        own = {"name": "apps-prod", "kind": "ClusterSecretStore"}
        self.assertRefused(external_secret([entry("infra/postgres", sourceRef=rerouted)], store=own), "route an entry")
        self.assertRefused(external_secret(data_from=[{"extract": {"key": "infra/postgres"}, "sourceRef": rerouted}], store=None),
                           "route an entry")
        self.assertRefused(external_secret([{"secretKey": "VALUE"}]), "application paths")

    def test_other_stores_are_left_to_their_own_vault_policies(self):
        own = {"name": "apps-prod", "kind": "ClusterSecretStore"}
        self.assertAdmitted(external_secret([entry("apps/shop/prod/database")], store=own))
        self.assertAdmitted(external_secret(data_from=[{"find": {"name": {"regexp": ".*"}}}], store=own))
        generated = {"generatorRef": {"apiVersion": "generators.external-secrets.io/v1alpha1", "kind": "Password", "name": "p"}}
        self.assertAdmitted(external_secret(data_from=[{"sourceRef": generated}]))

    def test_a_refused_external_secret_can_still_be_deleted(self):
        # External Secrets removes its finalizer with an UPDATE once deletion starts;
        # refusing it left apps/kibana-bootstrap-credentials undeletable (2026-12-03).
        refused = external_secret([entry("infra/postgres")])
        self.assertTrue(matches(POLICY, refused))
        self.assertRefused(refused, "application paths")
        deleting = copy.deepcopy(refused)
        deleting["metadata"]["deletionTimestamp"] = "2026-12-03T09:25:03Z"
        self.assertFalse(matches(POLICY, deleting))

    def test_the_kibana_administrator_password_is_not_readable_from_apps(self):
        # Applications' Kibana saved objects are imported from infra; nothing in
        # apps may copy the kibana_admin account's password, under any name.
        self.assertFalse([document for document in DOCUMENTS if document.get("kind") == "ExternalSecret"
                          and document["metadata"].get("namespace") == "apps"])
        for name in ("kibana-bootstrap-credentials", "shop-kibana"):
            with self.subTest(name=name):
                copied = external_secret([{"secretKey": "KIBANA_BOOTSTRAP_PASSWORD",
                                           "remoteRef": {"key": "infra/elasticsearch", "property": "kibana_bootstrap_password"}}])
                copied["metadata"]["name"] = name
                self.assertRefused(copied, "application paths")

    def test_indezy_reads_only_the_relay_key_by_the_owners_decision(self):
        relay = [entry("infra/smtp", "password")]
        self.assertAdmitted(external_secret(relay, name="indezy-mail", owner="indezy"))
        self.assertRefused(external_secret(relay, name="indezy-mail", owner="shop"), "application paths")
        self.assertRefused(external_secret(relay, name="indezy-mail", owner=None), "application paths")
        self.assertRefused(external_secret(relay, name="indezy-relay", owner="indezy"), "application paths")
        self.assertRefused(external_secret([entry("infra/smtp", "username")], name="indezy-mail", owner="indezy"), "application paths")
        self.assertRefused(external_secret(relay + [entry("infra/postgres")], name="indezy-mail", owner="indezy"), "application paths")
        self.assertRefused(external_secret(data_from=[{"extract": {"key": "infra/smtp"}}], name="indezy-mail", owner="indezy"),
                           "application paths")

    def test_no_other_platform_external_secret_in_apps_reads_infra(self):
        for path in sorted((ROOT / "k8s").rglob("*.yaml")):
            if "templates" in path.parts or "charts" in path.parts:
                continue
            for document in yaml.safe_load_all(path.read_text().replace("{{", "").replace("}}", "")):
                if (isinstance(document, dict) and document.get("kind") == "ExternalSecret"
                        and document["metadata"].get("namespace") == "apps"):
                    with self.subTest(f"{path.name}: {document['metadata']['name']}"):
                        self.assertAdmitted(document)


class CorpPolicy(unittest.TestCase):
    def assertAdmitted(self, obj):
        allowed, message = admit(CORP_POLICY, obj)
        self.assertTrue(allowed, message)

    def assertRefused(self, obj, says=""):
        allowed, message = admit(CORP_POLICY, obj)
        self.assertFalse(allowed, "admitted")
        self.assertIn(says, message)

    def corp_secret(self, data=None, data_from=None, store=STORE, name="corp-test"):
        obj = external_secret(data=data, data_from=data_from, store=store, name=name, owner=None, annotations={})
        obj["metadata"]["namespace"] = "corp"
        return obj

    def test_it_is_enforced_in_corp(self):
        self.assertEqual(CORP_BINDING["spec"]["validationActions"], ["Deny"])
        self.assertEqual(CORP_BINDING["spec"]["matchResources"], {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "corp"}}})
        self.assertEqual(CORP_POLICY["spec"]["failurePolicy"], "Fail")
        self.assertEqual(CORP_POLICY["spec"]["matchConditions"],
                         [{"name": "not-being-deleted", "expression": "!has(object.metadata.deletionTimestamp)"}])

    def test_corp_external_secrets_in_repo_are_admitted_and_never_read_postgres(self):
        found = 0
        for path in sorted((ROOT / "k8s/corp").glob("*.yaml")):
            for document in yaml.safe_load_all(path.read_text().replace("{{", "").replace("}}", "")):
                if (isinstance(document, dict) and document.get("kind") == "ExternalSecret"
                        and document["metadata"].get("namespace") == "corp"):
                    found += 1
                    with self.subTest(f"{path.name}: {document['metadata']['name']}"):
                        self.assertAdmitted(document)
                        for item in document.get("spec", {}).get("data", []):
                            self.assertNotEqual(item.get("remoteRef", {}).get("key"), "infra/postgres")
        self.assertGreaterEqual(found, 4)

    def test_corp_opt_in_template_external_secrets_are_admitted(self):
        found = 0
        for path in sorted((ROOT / "k8s/templates").glob("*.yaml")):
            raw = path.read_text()
            if "kind: ExternalSecret" not in raw and '"swirl-cloud.vault-external-secret"' not in raw:
                continue
            for block in raw.split("\n---"):
                if '"swirl-cloud.vault-external-secret"' in block:
                    for m in re.finditer(r'include\s+"swirl-cloud\.vault-external-secret"\s+\(dict\s+(.*?)\)\s*\}\}', block):
                        args_text = m.group(1)
                        keys_m = re.search(r'"keys"\s+\(list\s+([^)]+)\)', args_text)
                        kv = dict(re.findall(r'"([^"]+)"\s+"([^"]+)"', re.sub(r'"keys"\s+\(list\s+[^)]+\)', '', args_text)))
                        if kv.get("namespace") == "corp":
                            if keys_m:
                                data_items = [
                                    {"secretKey": sk, "remoteRef": {"key": kv["remoteKey"], "property": prop}}
                                    for sk, prop in (pair.split(":", 1) for pair in re.findall(r'"([^"]+)"', keys_m.group(1)))
                                ]
                            else:
                                data_items = [{"secretKey": kv["secretKey"], "remoteRef": {"key": kv["remoteKey"], "property": kv["property"]}}]
                            document = {
                                "apiVersion": "external-secrets.io/v1",
                                "kind": "ExternalSecret",
                                "metadata": {"name": kv["name"], "namespace": kv["namespace"]},
                                "spec": {
                                    "secretStoreRef": {"name": "vault-backend", "kind": "ClusterSecretStore"},
                                    "data": data_items,
                                },
                            }
                            found += 1
                            with self.subTest(f"templates/{path.name}: {document['metadata']['name']}"):
                                self.assertAdmitted(document)
                    continue
                if "kind: ExternalSecret" not in block:
                    continue
                cleaned = "\n".join(
                    ln for ln in block.splitlines()
                    if not ln.lstrip().startswith("{{-") and not ln.lstrip().startswith("{{")
                )
                document = yaml.safe_load(cleaned)
                if (isinstance(document, dict) and document.get("kind") == "ExternalSecret"
                        and document.get("metadata", {}).get("namespace") == "corp"):
                    found += 1
                    with self.subTest(f"templates/{path.name}: {document['metadata']['name']}"):
                        self.assertAdmitted(document)
        self.assertGreaterEqual(found, 11)

    def test_postgres_and_unlisted_platform_secrets_are_refused_in_corp(self):
        for key, prop in (("infra/postgres", "username"), ("infra/postgres", "password"),
                          ("infra/keycloak", "admin_password"), ("infra/gitlab", "root_password"),
                          ("infra/mongodb", "root_password"), ("apps/shop/prod/database", "password"),
                          ("platform/evidence-signing", "key"), ("corp/../infra/postgres", "password"),
                          ("corp/", "password"), ("corp/..hidden", "password")):
            with self.subTest(key=key, prop=prop):
                self.assertRefused(self.corp_secret([entry(key, prop)]), "infra/postgres")
        self.assertRefused(self.corp_secret(data_from=[{"extract": {"key": "infra/odoo"}}]), "infra/postgres")
        self.assertRefused(self.corp_secret(data_from=[{"extract": {"key": "corp/nextcloud"}}]), "infra/postgres")
        rerouted = {"storeRef": {"name": "vault-backend", "kind": "ClusterSecretStore"}}
        self.assertRefused(self.corp_secret([entry("infra/postgres", sourceRef=rerouted)], store=None), "route an entry")
        deleting = self.corp_secret([entry("infra/postgres")])
        deleting["metadata"]["deletionTimestamp"] = "2026-12-13T00:00:00Z"
        self.assertFalse(matches(CORP_POLICY, deleting))

    def test_vault_external_secrets_policy_covers_corp_and_excludes_platform_signing_prefix(self):
        script = (ROOT / "scripts/configure-vault.sh").read_text()
        start = script.index("policy write external-secrets-policy")
        end = script.index("\nEOF", start)
        policy = script[start:end]
        for required in (
            'path "secret/data/infra/*"',
            'path "secret/data/corp/*"',
            'path "secret/data/apps/*"',
        ):
            self.assertIn(required, policy)
        # secret/data/platform/* holds host-only signing keys (evidence-signing) and must never be readable by ESO.
        self.assertNotIn("secret/data/platform", script)


if __name__ == "__main__":
    unittest.main()
