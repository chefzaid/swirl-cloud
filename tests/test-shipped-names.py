#!/usr/bin/env python3
"""What every installation receives names none of the owner's own applications,
domain or account (TODO.md, Bugs: the owner's applications and name).

The files that still do are listed below with what keeps them there. The list
only shrinks: a listed file that no longer names them fails too, so its entry
goes with the fix, and a new file that names them fails until it is fixed."""
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# What an installation runs or shows: the chart and its files, the installer and
# its scripts, their configuration and the help center.
SHIPPED = ("k8s", "scripts", "config", "ansible", "help", "install.sh", "install-control-plane.sh",
           "prepare.md", "install.md", "README.md")
OWNER = re.compile(r"indezy|thoughty|designxprint|travelmapster|swirl-demo-app|swirlit|chefzaid|\bzaid\b", re.IGNORECASE)
ICONS = "the owner's applications' portal icons, until each application serves its own"
BRANDING = "the sign-in and portal branding, waiting on Needs Input (whose name and logo)"
KNOWN = {
    "k8s/platform/vault.yaml": "Indezy's read of the relay key, waiting on Needs Input",
    "k8s/files/prometheus/rules.yaml": "the Indezy alert rules, until Indezy publishes them as its own",
    "k8s/platform/homepage.yaml": ICONS,
    "k8s/files/homepage-icons/designxprint.png": ICONS,
    "k8s/files/homepage-icons/indezy.svg": ICONS,
    "k8s/files/homepage-icons/swirl-demo-app.svg": ICONS,
    "k8s/files/homepage-icons/thoughty.svg": ICONS,
    "k8s/files/homepage-icons/travelmapster.svg": ICONS,
    "k8s/files/homepage-custom.css": BRANDING,
    "k8s/files/homepage-custom.js": BRANDING,
    "k8s/files/portal-gate.mjs": BRANDING,
    "k8s/files/keycloak-theme/swirl.css": BRANDING,
    "k8s/files/keycloak-theme/theme.properties": BRANDING,
    "k8s/platform/keycloak.yaml": BRANDING,
    "k8s/files/password-blacklist.txt": "the organization's name in the password blacklist, a default of the branding",
    "scripts/generate-password-blacklist.py": "the organization's name in the password blacklist, a default of the branding",
}


def naming_files():
    listed = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--", *SHIPPED],
                            capture_output=True, text=True, check=True).stdout.split("\0")
    return {name for name in listed if name and OWNER.search(name + "\n" + (ROOT / name).read_bytes().decode("latin-1"))}


class ShippedNames(unittest.TestCase):
    def test_no_new_file_names_the_owner(self):
        found = naming_files()
        self.assertEqual([], sorted(found - set(KNOWN)),
                         "These shipped files name the owner's applications, domain or account; use the installation's "
                         "inputs or a neutral example (shop, example.com)")
        self.assertEqual([], sorted(set(KNOWN) - found), "No longer naming the owner: remove these from KNOWN")

    def test_the_pattern_matches_what_it_guards(self):
        for text in ("indezy-mail", "https://swirlit.dev/en/", "Thoughty", "swirl-demo-app.svg", "chefzaid/swirl-cloud"):
            self.assertRegex(text, OWNER)
        for text in ("Swirl Cloud", "swirl-cloud-identity", "__PUBLIC_DOMAIN__", "shop.example.com", "zaidan"):
            self.assertNotRegex(text, OWNER)


if __name__ == "__main__":
    unittest.main()
