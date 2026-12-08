#!/usr/bin/env python3
"""Guards for the predictable-password list both Keycloak realms refuse: the
committed list matches its generator, fits a ConfigMap, holds only lowercase
entries the realm policy would otherwise accept (Keycloak compares case-
insensitively), lists the usual "Word2026!" choices in English and French and
no strong password, names the organization only by the placeholder rendering
replaces with its slug, is mounted where Keycloak's blacklist policy reads it,
restarts Keycloak when it changes, and is named in both realms' policies."""
import importlib.util
from pathlib import Path
import re
import subprocess
import sys
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("blacklist", ROOT / "scripts/generate-password-blacklist.py")
blacklist = importlib.util.module_from_spec(spec)
spec.loader.exec_module(blacklist)
LIST = ROOT / "k8s/files/password-blacklist.txt"


class List(unittest.TestCase):
    def test_the_committed_list_is_the_generators(self):
        result = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/generate-password-blacklist.py"), "--check"],
                                capture_output=True, text=True)
        self.assertEqual(0, result.returncode, result.stderr)

    def test_it_fits_a_configmap_with_room_to_spare(self):
        self.assertLess(LIST.stat().st_size, 900_000)

    def test_entries_are_lowercase_and_would_pass_the_policy(self):
        entries = LIST.read_text().splitlines()
        self.assertGreater(len(entries), 10_000)
        self.assertEqual(sorted(set(entries)), entries)
        named = [e.replace("__ORGANIZATION_SLUG__", "acme") for e in entries]
        self.assertEqual([], [e for e in named if e != e.lower()][:5])
        self.assertEqual([], [e for e in entries if not blacklist.acceptable(e)][:5])

    def test_the_usual_choices_are_listed_and_strong_ones_are_not(self):
        entries = set(LIST.read_text().splitlines())
        for predictable in ("Password2026!", "Welcome2025!", "Bienvenue@2025", "Motdepasse123!", "Azerty123456!",
                            "Septembre2024!", "Changeme2026#", "Football1234!"):
            self.assertIn(predictable.lower(), entries, predictable)
        for strong in ("Str0ng!Passw0rd", "correct-horse-battery-staple-7", "Tq9#vLm2!xRw"):
            self.assertNotIn(strong.lower(), entries, strong)
        self.assertIn("__ORGANIZATION_SLUG__cloud2026!", entries)
        self.assertEqual([], [e for e in entries if re.search("swirl", e)], "an organization's own name is listed")

    def test_rendering_puts_in_the_organizations_slug(self):
        render = subprocess.run(["helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--set",
                                 "publicDomain=example.com,internalDnsZone=internal.example.com,gitopsRepositoryURL="
                                 "https://example.com/repo.git,cloudflareAccessTeamName=example,organizationSlug=acme"],
                                capture_output=True, text=True, check=True).stdout
        config = next(d for d in yaml.safe_load_all(render)
                      if d and d["kind"] == "ConfigMap" and d["metadata"]["name"] == "keycloak-password-blacklist")
        rendered = set(config["data"]["predictable-passwords.txt"].splitlines())
        self.assertIn("acmecloud2026!", rendered)
        self.assertFalse([e for e in rendered if "__" in e], "a placeholder is left in the rendered list")


class Wiring(unittest.TestCase):
    def test_keycloak_mounts_it_where_the_policy_reads(self):
        documents = [d for d in yaml.safe_load_all((ROOT / "k8s/platform/keycloak.yaml").read_text()) if d]
        config = next(d for d in documents if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "keycloak-password-blacklist")
        self.assertEqual("# swirl-cloud:file password-blacklist.txt", config["data"]["predictable-passwords.txt"].strip())
        pod = next(d for d in documents if d["kind"] == "Deployment")["spec"]["template"]
        mount = next(m for m in pod["spec"]["containers"][0]["volumeMounts"] if m["name"] == "password-blacklist")
        self.assertEqual("/opt/keycloak/data/password-blacklists", mount["mountPath"])
        self.assertEqual("pending", pod["metadata"]["annotations"]["swirl-cloud.io/password-blacklist"])
        render = (ROOT / "k8s/templates/resources.yaml").read_text()
        self.assertIn('"swirl-cloud.io/password-blacklist" "files/password-blacklist.txt"', render, "a new list restarts Keycloak")

    def test_both_realms_name_it(self):
        script = (ROOT / "k8s/platform/keycloak-sso.yaml").read_text()
        policies = re.findall(r'"passwordPolicy":\s*"([^"]+)"', script)
        self.assertEqual(2, len(policies), policies)
        for policy in policies:
            self.assertIn("passwordBlacklist(predictable-passwords.txt)", policy)
            self.assertIn("length(12)", policy)

    def test_the_installer_refuses_a_listed_administrator_password(self):
        library = (ROOT / "scripts/lib/sso-admin.sh").read_text()
        self.assertIn("k8s/files/password-blacklist.txt", library)


if __name__ == "__main__":
    unittest.main()
