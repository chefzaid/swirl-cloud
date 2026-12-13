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

    def test_enabled_renders_selector_scoped_gateway_redirect_and_platform_routes(self):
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

        # Platform HTTPRoutes alongside legacy Ingress
        for expected in ("swirl-cloud-portal", "swirl-cloud-grafana", "swirl-cloud-argocd",
                         "swirl-cloud-gitlab", "swirl-cloud-keycloak"):
            self.assertIn(expected, routes)
        portal_rules = routes["swirl-cloud-portal"]["spec"]["rules"]
        self.assertEqual(portal_rules[0]["backendRefs"][0], {"name": "cloud-control-plane", "port": 8090})
        self.assertEqual(portal_rules[1]["backendRefs"][0], {"name": "homepage", "port": 3000})

    def test_tcp_tls_routes_and_reference_grant_plus_traefik_overlay(self):
        res = self.render({
            "gatewayApi": {
                "enabled": True,
                "platformRoutes": False,
                "extraListeners": [
                    {"name": "git-ssh", "protocol": "TCP", "port": 2222},
                    {"name": "tls-pass", "protocol": "TLS", "port": 8445, "hostname": "mtls.example.com"},
                ],
                "tcpRoutes": [{"name": "gitlab-ssh", "sectionName": "git-ssh", "service": "gitlab", "port": 22}],
                "tlsRoutes": [{"name": "mtls-app", "sectionName": "tls-pass", "hostname": "mtls.example.com", "service": "mtls-svc", "port": 8443}],
                "referenceGrants": [{"name": "allow-infra-to-apps", "toNamespace": "apps", "serviceName": "demo-app"}],
            },
        })
        self.assertEqual(res.returncode, 0, res.stderr)
        docs = [d for d in yaml.safe_load_all(res.stdout) if d]
        kinds = {d["kind"]: d for d in docs}
        self.assertIn("TCPRoute", kinds)
        self.assertEqual(kinds["TCPRoute"]["spec"]["rules"][0]["backendRefs"][0], {"name": "gitlab", "port": 22})
        self.assertIn("TLSRoute", kinds)
        self.assertEqual(kinds["TLSRoute"]["spec"]["hostnames"], ["mtls.example.com"])
        self.assertIn("ReferenceGrant", kinds)
        self.assertEqual(kinds["ReferenceGrant"]["metadata"]["namespace"], "apps")

        overlay = yaml.safe_load((ROOT / "config/traefik-gateway-api-values.yaml").read_text())
        self.assertTrue(overlay["providers"]["kubernetesGateway"]["enabled"])
        self.assertTrue(overlay["providers"]["kubernetesGateway"]["experimentalChannel"])
        self.assertEqual("traefik", overlay["gatewayClass"]["name"])


if __name__ == "__main__":
    unittest.main()
