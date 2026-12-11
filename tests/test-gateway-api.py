#!/usr/bin/env python3
"""Tests for opt-in Kubernetes Gateway API support on Traefik (TODO §49)."""

import json
from pathlib import Path
import subprocess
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


class GatewayApiTests(unittest.TestCase):
    def render(self, overrides):
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump({**BASE_VALUES, **overrides}, f)
            f.flush()
            return subprocess.run(
                ["helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--namespace", "infra",
                 "--values", f.name, "--show-only", "templates/gateway-api.yaml"],
                capture_output=True, text=True, check=False,
            )

    def test_disabled_by_default(self):
        res = self.render({})
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("could not find template", res.stderr)

    def test_enabled_renders_selector_scoped_gateway_redirect_and_optional_api_route(self):
        res = self.render({"gatewayApi": {"enabled": True}, "cloudControlPlane": {"enabled": True}})
        self.assertEqual(res.returncode, 0, res.stderr)
        docs = [d for d in yaml.safe_load_all(res.stdout) if d]
        gw = next(d for d in docs if d["kind"] == "Gateway")
        https = next(l for l in gw["spec"]["listeners"] if l["name"] == "websecure")
        self.assertEqual(https["allowedRoutes"]["namespaces"]["from"], "Selector")
        self.assertEqual(https["tls"]["certificateRefs"][0]["name"], "example-origin-tls")

        routes = {d["metadata"]["name"]: d for d in docs if d["kind"] == "HTTPRoute"}
        self.assertIn("swirl-cloud-http-redirect", routes)
        self.assertIn("cloud-control-plane", routes)
        self.assertEqual(routes["cloud-control-plane"]["spec"]["hostnames"], ["api.example.com"])
        self.assertEqual(routes["cloud-control-plane"]["spec"]["rules"][0]["backendRefs"][0],
                         {"name": "cloud-control-plane", "port": 8090})


if __name__ == "__main__":
    unittest.main()
