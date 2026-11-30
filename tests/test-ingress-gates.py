#!/usr/bin/env python3
"""Guard for every Ingress of the platform and corporate manifests: each route
carries a sign-in gate (OAuth2 Proxy or an access-group middleware), or is
listed below because the service signs people in itself, with the reason. A
new Ingress without either fails here instead of reaching the internet."""
from pathlib import Path
import re
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
GATE = re.compile(r"-(platform-sso|platform-access-[a-z-]+|zammad-access)@kubernetescrd")
# Ingress name: why it has no gate of its own.
SIGNS_IN_ITSELF = {
    "infra-ingress": "Argo CD, Grafana, Kafka UI and Portainer sign in through Keycloak with native OIDC",
    "sonarqube-api-ingress": "token-authenticated SonarQube API for CI scanners",
    "gitlab-ingress": "GitLab signs in through Keycloak; Git over HTTPS uses tokens",
    "gitlab-registry-ingress": "the Registry authenticates every client with GitLab tokens",
    "keycloak-ingress": "the sign-in service itself",
    "vault-ingress": "Vault signs in through Keycloak OIDC or tokens",
    "vault-ui-theme": "static stylesheet for Vault's own sign-in page",
    "vaultwarden": "Vaultwarden signs in through Keycloak and encrypts vaults client-side",
    "odoo": "Odoo signs in through Keycloak and serves the public website and live chat",
}


def ingresses():
    for directory in ("platform", "corp"):
        for path in sorted((ROOT / "k8s" / directory).glob("*.yaml")):
            for document in yaml.safe_load_all(path.read_text().replace("{{", "").replace("}}", "")):
                if isinstance(document, dict) and document.get("kind") == "Ingress":
                    yield path, document


class Gates(unittest.TestCase):
    def test_every_route_is_gated_or_signs_in_itself(self):
        ungated, seen = [], set()
        for path, ingress in ingresses():
            name = ingress["metadata"]["name"]
            middlewares = (ingress["metadata"].get("annotations") or {}).get("traefik.ingress.kubernetes.io/router.middlewares", "")
            if GATE.search(middlewares):
                continue
            if name in SIGNS_IN_ITSELF:
                seen.add(name)
            else:
                ungated.append(f"{path.relative_to(ROOT)}: {name}")
        self.assertEqual([], ungated, "add a sign-in middleware, or list the Ingress with the reason it needs none")
        self.assertEqual(set(SIGNS_IN_ITSELF), seen, "a listed Ingress is gated now (or gone); remove it")

    def test_the_scan_sees_the_ingresses(self):
        self.assertGreater(len(list(ingresses())), 12)


if __name__ == "__main__":
    unittest.main()
