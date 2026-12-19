#!/usr/bin/env python3
"""Guards for the stable release channel (owner's decision, 2026-11-29): each
release is supported until three months after the next one, the latest until
its successor plus three months; `release.py versions` lists the dates from the
tags, and a bundle carries them in support.json and its release notes, with the
upgrade notes."""
from datetime import date
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("release", ROOT / "scripts/release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)
DIGEST = "sha256:" + "a" * 64


class Periods(unittest.TestCase):
    def test_three_months_after_the_next_release(self):
        periods = release.support_periods([("2.1.0", date(2027, 3, 10)), ("2.0.0", date(2027, 1, 5)),
                                           ("2.2.0", date(2027, 11, 30))])
        self.assertEqual(["2.0.0", "2.1.0", "2.2.0"], [p["version"] for p in periods])
        self.assertEqual(["2027-06-10", "2028-02-29", None], [p["end_of_support"] for p in periods])
        self.assertEqual({"stable"}, {p["channel"] for p in periods})

    def test_month_ends_and_years(self):
        self.assertEqual(date(2027, 2, 28), release.add_months(date(2026, 11, 30), 3))
        self.assertEqual(date(2028, 2, 29), release.add_months(date(2027, 11, 30), 3))
        self.assertEqual(date(2027, 1, 15), release.add_months(date(2026, 10, 15), 3))

    def test_same_day_releases_follow_their_versions(self):
        periods = release.support_periods([("1.10.0", date(2027, 1, 1)), ("1.9.0", date(2027, 1, 1))])
        self.assertEqual(["1.9.0", "1.10.0"], [p["version"] for p in periods])

    def test_wording(self):
        self.assertEqual("supported until 2027-06-10", release.support_text({"end_of_support": "2027-06-10"}))
        self.assertEqual("supported until 3 months after the next release", release.support_text({"end_of_support": None}))

    def test_inventory_extracts_cert_manager_digests_and_multiline_ci_images(self):
        inv = release.inventory()
        names = {item["name"] for item in inv["images"]}
        for expected in (
            "cert-manager chart image (chart default image)",
            "cert-manager chart webhook.image (chart default image)",
            "cert-manager chart cainjector.image (chart default image)",
            "cert-manager chart acmesolver.image (chart default image)",
            "cert-manager chart startupapicheck.image (chart default image)",
        ):
            self.assertIn(expected, names)
        sources = {(item["name"], item["source"]) for item in inv["images"]}
        self.assertIn(("docker.io/library/node", ".gitlab-ci.yml"), sources)


class Bundle(unittest.TestCase):
    def setUp(self):
        self.repo = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.repo / "scripts").mkdir()
        shutil.copy(ROOT / "scripts/release.py", self.repo / "scripts/release.py")
        (self.repo / "k8s").mkdir()
        (self.repo / "k8s/db.yaml").write_text(f"image: docker.io/library/postgres:18@{DIGEST}\n")
        (self.repo / "config").mkdir()
        (self.repo / "config/platform.env").write_text("DEFAULT_K3S_INSTALL_VERSION=v1.36.4+k3s1\nDEFAULT_HELM_VERSION=v3.22.0\n")
        entries = []
        for name, licence in {"docker.io/library/postgres": "PostgreSQL", "k3s": "Apache-2.0", "helm": "Apache-2.0"}.items():
            entries.append(f"  - name: {name}\n    licence: {licence}\n    source: https://example.org/source\n"
                           "    customer_use: allowed\n    obligations: Keep the notice.\n    maintainer: Example\n"
                           "    jurisdiction: Example\n    end_of_life: latest-only\n    support_source: https://example.org/s\n")
        (self.repo / "config/third-party-licences.yaml").write_text("components:\n" + "".join(entries))
        self.git("init", "-q")

    def git(self, *args, when=None):
        env = {**os.environ}
        if when:
            env.update(GIT_COMMITTER_DATE=f"{when}T12:00:00Z", GIT_AUTHOR_DATE=f"{when}T12:00:00Z")
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", *args], cwd=self.repo,
                       check=True, capture_output=True, env=env)

    def tag(self, version, when):
        (self.repo / "k8s/Chart.yaml").write_text(f"apiVersion: v2\nname: swirl-cloud\nversion: {version}\n")
        self.git("add", "-A", when=when)
        self.git("commit", "-q", "-m", f"Release {version}", when=when)
        self.git("tag", "-a", f"v{version}", "-m", f"Swirl Cloud {version}", when=when)

    def release(self, *arguments):
        return subprocess.run([sys.executable, str(self.repo / "scripts/release.py"), *arguments], cwd=self.repo,
                              capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})

    def test_versions_and_bundle_carry_the_support_dates(self):
        self.tag("2.0.0", "2027-01-05")
        self.tag("2.1.0", "2027-03-10")
        listing = self.release("versions")
        self.assertEqual(0, listing.returncode, listing.stderr)
        self.assertEqual(["2.1.0        2027-03-10  stable  supported until 3 months after the next release",
                          "2.0.0        2027-01-05  stable  supported until 2027-06-10"], listing.stdout.splitlines())
        result = self.release("bundle", "--ref", "v2.1.0", "--output-dir", str(self.repo / "dist"))
        self.assertEqual(0, result.returncode, result.stderr)
        bundle = self.repo / "dist/swirl-cloud-2.1.0"
        support = json.loads((bundle / "support.json").read_text())
        self.assertEqual("stable", support["channel"])
        self.assertEqual([("2.0.0", "2027-06-10"), ("2.1.0", None)],
                         [(p["version"], p["end_of_support"]) for p in support["releases"]])
        notes = (bundle / "RELEASE-NOTES.md").read_text()
        self.assertIn("## Support\n\nChannel `stable`, supported until 3 months after the next release.\n"
                      "2.0.0 is supported until 2027-06-10.", notes)
        self.assertIn("  support.json\n", (bundle / "SHA256SUMS").read_text())
        # Verify passes on clean bundle, fails if an unexpected subdirectory, empty SHA256SUMS, or symlink SHA256SUMS is introduced
        self.assertEqual(0, self.release("verify", str(bundle)).returncode)
        (bundle / "planted-dir").mkdir()
        self.assertEqual(1, self.release("verify", str(bundle)).returncode)
        (bundle / "planted-dir").rmdir()
        empty_dir = self.repo / "dist/empty-bundle"
        empty_dir.mkdir()
        (empty_dir / "SHA256SUMS").write_text("", encoding="utf-8")
        self.assertEqual(1, self.release("verify", str(empty_dir)).returncode)
        sym_dir = self.repo / "dist/sym-bundle"
        sym_dir.mkdir()
        (sym_dir / "SHA256SUMS").symlink_to(bundle / "SHA256SUMS")
        self.assertEqual(1, self.release("verify", str(sym_dir)).returncode)

    def test_a_bundle_before_its_tag_counts_itself_as_the_latest(self):
        self.tag("2.0.0", "2027-01-05")
        (self.repo / "k8s/Chart.yaml").write_text("apiVersion: v2\nname: swirl-cloud\nversion: 2.1.0\n")
        self.git("commit", "-q", "-am", "Release 2.1.0", when="2027-03-10")
        result = self.release("bundle", "--output-dir", str(self.repo / "dist"))
        self.assertEqual(0, result.returncode, result.stderr)
        support = json.loads((self.repo / "dist/swirl-cloud-2.1.0/support.json").read_text())
        self.assertEqual([("2.0.0", "2027-06-10"), ("2.1.0", None)],
                         [(p["version"], p["end_of_support"]) for p in support["releases"]])

    def test_upgrade_notes(self):
        """A bundle and the changelog say what an upgrade involves: the contract,
        K3s, the installer's charts, changed images (with the checks a database
        needs) and the release's own manual steps."""
        entries = []
        for name in ("docker.io/library/postgres", "docker.io/library/nginx", "helm-chart:traefik", "k3s", "helm"):
            entries.append(f"  - name: {name}\n    licence: MIT\n    source: https://example.org/source\n"
                           "    customer_use: allowed\n    obligations: Keep the notice.\n    maintainer: Example\n"
                           "    jurisdiction: Example\n    end_of_life: latest-only\n    support_source: https://example.org/s\n")
        (self.repo / "config/third-party-licences.yaml").write_text("components:\n" + "".join(entries))

        def state(contract, k3s, traefik, postgres, nginx_digest):
            (self.repo / "config/platform.env").write_text(
                f"PLATFORM_CONTRACT_VERSION={contract}\nDEFAULT_K3S_INSTALL_VERSION={k3s}\nDEFAULT_HELM_VERSION=v3.22.0\n"
                f"DEFAULT_TRAEFIK_CHART_VERSION={traefik}\n")
            (self.repo / "k8s/db.yaml").write_text(f"image: docker.io/library/postgres:{postgres}@{DIGEST}\n"
                                                   f"---\nimage: docker.io/library/nginx:1.30@sha256:{nginx_digest * 64}\n")

        state(6, "v1.36.4+k3s1", "42.3.0", "18.6-bookworm", "b")
        self.tag("2.0.0", "2027-01-05")
        unchanged = self.release("upgrade-notes")
        self.assertEqual("- No component, contract or K3s change: Argo CD applies the release on its next sync.\n", unchanged.stdout)
        state(7, "v1.36.6+k3s1", "42.4.1", "18.7-bookworm", "c")
        (self.repo / "docs/upgrade-notes").mkdir(parents=True)
        (self.repo / "docs/upgrade-notes/2.1.0.md").write_text("1. Rerun `./install.sh --sso` before the sync.\n")
        self.tag("2.1.0", "2027-03-10")
        result = self.release("bundle", "--ref", "v2.1.0", "--output-dir", str(self.repo / "dist"))
        self.assertEqual(0, result.returncode, result.stderr)
        notes = (self.repo / "dist/swirl-cloud-2.1.0/RELEASE-NOTES.md").read_text()
        section = notes.split("## Upgrade notes\n\n", 1)[1].split("\n## ", 1)[0]
        self.assertEqual([
            "- The deployment contract changes from 6 to 7: run this release's `./install.sh` (or `ansible/deploy.yml`) "
            "on the bootstrap control plane; earlier playbooks refuse it.",
            "- K3s v1.36.4+k3s1 → v1.36.6+k3s1: upgrade the nodes one at a time, one Kubernetes minor at a time "
            "([image updates](docs/operations.md#image-updates)).",
            "- Charts the installer manages: traefik 42.3.0 → 42.4.1; rerun `./install.sh`, which upgrades them (Argo CD does not).",
            "- Images, applied by Argo CD on its next sync: docker.io/library/postgres 18.6-bookworm → 18.7-bookworm "
            "(check PostgreSQL first: [image updates](docs/operations.md#image-updates)).",
            "Manual steps for this release:", "", "1. Rerun `./install.sh --sso` before the sync.", ""], section.split("\n"))
        # A new digest of the same version is not an upgrade step.
        self.assertNotIn("nginx", section)
        # prepare writes the same notes under the changelog entry.
        state(7, "v1.37.1+k3s1", "42.4.1", "18.7-bookworm", "c")
        self.git("commit", "-q", "-am", "Move to K3s 1.37", when="2027-04-01")
        prepared = self.release("prepare", "2.2.0")
        self.assertEqual(0, prepared.returncode, prepared.stderr)
        changelog = (self.repo / "CHANGELOG.md").read_text()
        self.assertIn("- Move to K3s 1.37\n\n### Upgrade notes\n\n- K3s v1.36.6+k3s1 → v1.37.1+k3s1:", changelog)

    def test_no_release_yet(self):
        (self.repo / "k8s/Chart.yaml").write_text("apiVersion: v2\nname: swirl-cloud\nversion: 0.1.0\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "init")
        self.assertEqual("No release tagged yet.\n", self.release("versions").stdout)


if __name__ == "__main__":
    unittest.main()
