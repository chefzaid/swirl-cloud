#!/usr/bin/env python3
"""Tests for Pulp 3 build package proxy allowlist and CI client config compiler (TODO §48 / ADR 0058)."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import package_proxy as pp  # noqa: E402


class PackageProxyTests(unittest.TestCase):
    def test_compiles_default_pulp_remotes_and_offline_ci_configs(self):
        remotes = pp.compile_pulp_remotes()
        self.assertEqual([r["ecosystem"] for r in remotes], ["apt", "maven", "npm", "pypi"])
        for r in remotes:
            self.assertTrue(r["tls_validation"])
            self.assertEqual(r["policy"], "on_demand")

        configs = pp.render_ci_client_configs("https://packages.cloud.example.internal")
        self.assertEqual(set(configs), {"pip.conf", ".npmrc", "settings.xml", "ubuntu.sources"})
        self.assertIn("https://packages.cloud.example.internal/pulp/content/swirl-pypi/simple/", configs["pip.conf"])
        self.assertIn("registry=https://packages.cloud.example.internal/pulp/content/swirl-npm/", configs[".npmrc"])
        self.assertIn("<mirrorOf>*</mirrorOf>", configs["settings.xml"])
        self.assertIn("https://packages.cloud.example.internal/pulp/content/swirl-apt/", configs["ubuntu.sources"])

    def test_refuses_unapproved_upstream_plaintext_http_or_embedded_credentials(self):
        with self.assertRaises(pp.PackageProxyError):
            pp.compile_pulp_remotes({"npm": "https://evil-registry.example.net/"})
        with self.assertRaises(pp.PackageProxyError):
            pp.compile_pulp_remotes({"pypi": "http://pypi.org/simple/"}, allowed_hosts=["pypi.org"])
        with self.assertRaises(pp.PackageProxyError):
            pp.compile_pulp_remotes({"pypi": "https://user:pass@pypi.org/simple/"}, allowed_hosts=["pypi.org"])
        with self.assertRaises(pp.PackageProxyError):
            pp.compile_pulp_remotes({"cargo": "https://crates.io/"})
        with self.assertRaises(pp.PackageProxyError):
            pp.render_ci_client_configs("http://packages.cloud.example.internal")
        for bad_base in (
            "https://packages.cloud.example.internal/\n[injected]",
            "https://packages.cloud.example.internal/<mirror>",
            "https://packages.cloud.example.internal/a b",
            "https://packages.cloud.example.internal/?q=1",
            "https://packages.cloud.example.internal/../escape",
        ):
            with self.assertRaises(pp.PackageProxyError):
                pp.render_ci_client_configs(bad_base)
        with self.assertRaises(pp.PackageProxyError):
            pp.compile_pulp_remotes(allowed_hosts="pypi.org")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
