#!/usr/bin/env python3
"""Guards for field encryption through Vault's transit engine: onboarding
enables the engine once, creates one non-exportable key per application and
environment, keeps old key versions decryptable, grants the application's
service account only encrypt, decrypt and rewrap on its own key through its
environment's auth mount, rotates on request, and refuses another engine at
transit/ and invalid names; the contract takes {"serviceAccount": ...} only."""
import importlib.util
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts/lib"))
spec = importlib.util.spec_from_file_location("application_data", ROOT / "scripts/configure-application-data.py")
data = importlib.util.module_from_spec(spec)
spec.loader.exec_module(data)


class FakeVault:
    def __init__(self, mounts=None, keys=()):
        self.mounts = mounts if mounts is not None else {"secret/": {"type": "kv"}}
        self.keys = set(keys)
        self.calls = []

    def request(self, method, path, body=None, missing=False):
        self.calls.append((method, path, body))
        if path == "/v1/sys/mounts" and method == "GET":
            return {"data": self.mounts}
        if path == "/v1/sys/mounts/transit":
            self.mounts["transit/"] = {"type": body["type"]}
            return None
        match = re.fullmatch(r"/v1/transit/keys/([^/]+)", path)
        if match and method == "GET":
            return {"data": {"name": match[1]}} if match[1] in self.keys else None
        if match and method == "POST":
            self.keys.add(match[1])
        return None

    def written(self, path):
        return [body for method, p, body in self.calls if p == path and method in ("POST", "PUT")]


class Transit(unittest.TestCase):
    def provision(self, vault, rotate=False, account="shop-server", namespace="apps", environment="prod"):
        return data.provision_transit(vault, data.identity("shop", environment), account, namespace, rotate)

    def test_first_run_creates_engine_key_policy_and_role(self):
        vault = FakeVault()
        self.assertEqual(("shop-prod", "shop-transit"), self.provision(vault))
        self.assertEqual([{"type": "transit", "description": "Application field encryption"}], vault.written("/v1/sys/mounts/transit"))
        key = vault.written("/v1/transit/keys/shop-prod")[0]
        self.assertEqual(("aes256-gcm96", False, False), (key["type"], key["exportable"], key["allow_plaintext_backup"]))
        self.assertEqual({"deletion_allowed": False, "min_decryption_version": 1},
                         vault.written("/v1/transit/keys/shop-prod/config")[0])
        policy = vault.written("/v1/sys/policies/acl/application-transit-shop-prod")[0]["policy"]
        self.assertEqual({"transit/encrypt/shop-prod", "transit/decrypt/shop-prod", "transit/rewrap/shop-prod"},
                         set(re.findall(r'path "([^"]+)"', policy)))
        self.assertNotIn("transit/keys", policy, "the key itself stays out of reach")
        self.assertEqual(['["update"]'] * 3, re.findall(r'capabilities = (\[[^\]]*\])', policy))
        role = vault.written("/v1/auth/kubernetes-prod/role/shop-transit")[0]
        self.assertEqual((["shop-server"], ["apps"], ["application-transit-shop-prod"], "vault"),
                         (role["bound_service_account_names"], role["bound_service_account_namespaces"],
                          role["token_policies"], role["audience"]))
        self.assertFalse(vault.written("/v1/transit/keys/shop-prod/rotate"))

    def test_reruns_keep_the_key_and_rotation_is_explicit(self):
        vault = FakeVault(mounts={"transit/": {"type": "transit"}}, keys={"shop-uat"})
        self.provision(vault, environment="uat", namespace="apps-uat")
        self.assertFalse(vault.written("/v1/sys/mounts/transit"))
        self.assertFalse(vault.written("/v1/transit/keys/shop-uat"), "an existing key is never recreated")
        self.provision(vault, environment="uat", namespace="apps-uat", rotate=True)
        self.assertEqual(1, len(vault.written("/v1/transit/keys/shop-uat/rotate")))
        self.assertEqual(["apps-uat"], vault.written("/v1/auth/kubernetes-uat/role/shop-transit")[-1]["bound_service_account_namespaces"])

    def test_refusals(self):
        vault = FakeVault(mounts={"transit/": {"type": "kv"}})
        with self.assertRaisesRegex(data.ServiceError, "not a transit engine"):
            self.provision(vault)
        for account, namespace in (("Shop", "apps"), ("", "apps"), ("shop", "apps/../infra"), ("shop", None)):
            vault = FakeVault()
            with self.subTest(account=account, namespace=namespace), self.assertRaises(data.ServiceError):
                self.provision(vault, account=account, namespace=namespace)


class Contract(unittest.TestCase):
    BASE = {"inventory": "infra/deployment-environments.json", "settingsDirectory": "infra/environments",
            "defaultEnvironment": "int", "dataServices": ["postgres", "redis", "kafka"]}

    def test_field_encryption_names_one_service_account(self):
        from environment_onboarding import validate_declaration
        from repository_onboarding import OnboardingError
        validate_declaration({"deployment": {**self.BASE, "fieldEncryption": {"serviceAccount": "shop-server"}}})
        for bad in (True, {}, {"serviceAccount": "Shop"}, {"serviceAccount": "shop", "keys": 2}, {"serviceAccount": 3}):
            with self.subTest(bad), self.assertRaises(OnboardingError):
                validate_declaration({"deployment": {**self.BASE, "fieldEncryption": bad}})


if __name__ == "__main__":
    unittest.main()
