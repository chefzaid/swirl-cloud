#!/usr/bin/env python3
"""Guards for the stable release channel (owner's decision, 2026-11-29): each
release is supported until three months after the next one, the latest until
its successor plus three months; `release.py versions` lists the dates from the
tags, and a bundle carries them in support.json and its release notes."""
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

    def test_a_bundle_before_its_tag_counts_itself_as_the_latest(self):
        self.tag("2.0.0", "2027-01-05")
        (self.repo / "k8s/Chart.yaml").write_text("apiVersion: v2\nname: swirl-cloud\nversion: 2.1.0\n")
        self.git("commit", "-q", "-am", "Release 2.1.0", when="2027-03-10")
        result = self.release("bundle", "--output-dir", str(self.repo / "dist"))
        self.assertEqual(0, result.returncode, result.stderr)
        support = json.loads((self.repo / "dist/swirl-cloud-2.1.0/support.json").read_text())
        self.assertEqual([("2.0.0", "2027-06-10"), ("2.1.0", None)],
                         [(p["version"], p["end_of_support"]) for p in support["releases"]])

    def test_no_release_yet(self):
        (self.repo / "k8s/Chart.yaml").write_text("apiVersion: v2\nname: swirl-cloud\nversion: 0.1.0\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "init")
        self.assertEqual("No release tagged yet.\n", self.release("versions").stdout)


if __name__ == "__main__":
    unittest.main()
