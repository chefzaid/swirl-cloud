#!/usr/bin/env python3
"""Tests for opt-in pull-through registry cache and K3s mirror renderer (TODO §63)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[1]
BASE_VALUES = {
    "publicDomain": "example.com",
    "internalDnsZone": "internal.example.com",
    "gitopsRepositoryURL": "https://example.com/swirl-cloud.git",
    "cloudflareAccessTeamName": "team",
    "organizationName": "Example",
    "organizationSlug": "example",
    "tlsSecretName": "example-origin-tls",
}


class RegistryPullThroughTests(unittest.TestCase):
    def _render(self, overrides: dict) -> subprocess.CompletedProcess:
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump({**BASE_VALUES, **overrides}, f)
            f.flush()
            return subprocess.run(
                ["helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--namespace", "infra",
                 "--values", f.name, "--show-only", "templates/registry-pull-through.yaml"],
                capture_output=True, text=True, check=False,
            )

    def test_disabled_by_default_and_enabled_renders_five_hardened_mirrors(self) -> None:
        r_off = self._render({})
        self.assertNotEqual(0, r_off.returncode)

        r_on = self._render({"registryPullThrough": {"enabled": True}})
        self.assertEqual(0, r_on.returncode, r_on.stderr)
        docs = [d for d in yaml.safe_load_all(r_on.stdout) if d]
        deps = [d for d in docs if d["kind"] == "Deployment"]
        svcs = [d for d in docs if d["kind"] == "Service"]
        nps = [d for d in docs if d["kind"] == "NetworkPolicy"]
        self.assertEqual(5, len(deps))
        self.assertEqual(5, len(svcs))
        self.assertEqual(5, len(nps))
        for dep in deps:
            ps = dep["spec"]["template"]["spec"]
            self.assertFalse(ps["hostUsers"])
            c0 = ps["containers"][0]
            self.assertIn("@sha256:", c0["image"])
            self.assertTrue(c0["securityContext"]["readOnlyRootFilesystem"])
        for np in nps:
            exc = set(np["spec"]["egress"][-1]["to"][0]["ipBlock"]["except"])
            self.assertTrue({"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "100.64.0.0/10"}.issubset(exc))

    def test_render_registries_yaml_online_and_air_gapped(self) -> None:
        r_on = subprocess.run(
            [sys.executable, str(ROOT / "scripts/render-registry-mirrors.py"),
             "--registry-host", "registry.example.com"],
            capture_output=True, text=True, check=True,
        )
        cfg = yaml.safe_load(r_on.stdout)
        self.assertEqual(["http://10.43.255.251:5050"], cfg["mirrors"]["registry.example.com"]["endpoint"])
        self.assertEqual(2, len(cfg["mirrors"]["docker.io"]["endpoint"]))
        self.assertEqual("http://10.43.255.241:5000", cfg["mirrors"]["docker.io"]["endpoint"][0])

        r_ag = subprocess.run(
            [sys.executable, str(ROOT / "scripts/render-registry-mirrors.py"),
             "--registry-host", "registry.example.com", "--air-gapped"],
            capture_output=True, text=True, check=True,
        )
        cfg_ag = yaml.safe_load(r_ag.stdout)
        self.assertEqual(["http://10.43.255.241:5000"], cfg_ag["mirrors"]["docker.io"]["endpoint"])
        self.assertEqual(["http://10.43.255.242:5000"], cfg_ag["mirrors"]["quay.io"]["endpoint"])


if __name__ == "__main__":
    unittest.main()
