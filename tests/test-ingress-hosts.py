#!/usr/bin/env python3
"""Platform hostnames route only to the platform (k8s/base/ingress-hosts.yaml),
run with tests/cel_subset.py. Outside infra and corp: an application's Ingress
for its own host is admitted; one for a platform host (even on a longer path,
which Traefik would prefer), without a host, with a wildcard host or a default
backend is refused; an IngressRoute must start with Host(`one.host`) and only
narrow it with &&; TCP routes need one HostSNI; UDP routes are refused. The
reserved list equals the hosts the platform's own Ingresses route, and infra and
corp, where those live, are outside the binding."""
from pathlib import Path
import re
import sys
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from cel_subset import admit  # noqa: E402

DOMAIN = "swirlit.dev"


def load(path):
    text = (ROOT / path).read_text().replace("__PUBLIC_DOMAIN__", DOMAIN)
    return [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]


POLICY, BINDING = load("k8s/base/ingress-hosts.yaml")


def ingress(*hosts, path="/", tls=None, default_backend=False):
    backend = {"service": {"name": "web", "port": {"number": 80}}}
    rules = [{"http": {"paths": [{"path": path, "pathType": "Prefix", "backend": backend}]},
              **({"host": host} if host is not None else {})} for host in hosts]
    spec = {"rules": rules}
    if tls:
        spec["tls"] = [{"hosts": tls, "secretName": "x"}]
    if default_backend:
        spec["defaultBackend"] = backend
    return {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "metadata": {"name": "web", "namespace": "apps"}, "spec": spec}


def route(kind, *matches):
    return {"apiVersion": "traefik.io/v1alpha1", "kind": kind, "metadata": {"name": "web", "namespace": "apps"},
            "spec": {"routes": [{"match": match, "services": [{"name": "web", "port": 80}]} for match in matches]}}


class PlatformHosts(unittest.TestCase):
    def allowed(self, obj):
        return admit(POLICY, obj)[0]

    def test_an_application_ingress_for_its_own_host_is_admitted(self):
        self.assertTrue(self.allowed(ingress("shop.swirlit.dev")))
        self.assertTrue(self.allowed(ingress("shop.swirlit.dev", "www.shop.example", tls=["shop.swirlit.dev", "*.swirlit.dev"])))
        self.assertTrue(self.allowed(ingress("keycloak.swirlit.dev.example.org")))
        self.assertTrue(self.allowed(ingress("auth.keycloak.swirlit.dev")))

    def test_a_platform_host_is_refused_whatever_the_path(self):
        for host in ("keycloak.swirlit.dev", "grafana.swirlit.dev", "Gitlab.swirlit.dev", "vault.swirlit.dev"):
            for path in ("/", "/auth/realms/swirl/protocol/openid-connect/auth"):
                with self.subTest(host=host, path=path):
                    allowed, message = admit(POLICY, ingress("shop.swirlit.dev", host, path=path))
                    self.assertFalse(allowed)
                    if host.islower():
                        self.assertIn(host, message)
        self.assertFalse(self.allowed(ingress("shop.swirlit.dev", tls=["keycloak.swirlit.dev"])))

    def test_rules_that_match_every_host_are_refused(self):
        for obj in (ingress(None), ingress("shop.swirlit.dev", None), ingress(""), ingress("*.swirlit.dev"),
                    ingress("shop.swirlit.dev", default_backend=True)):
            with self.subTest(obj=obj["spec"]):
                self.assertFalse(self.allowed(obj))

    def test_ingress_routes_name_one_host_and_only_narrow_it(self):
        admitted = ["Host(`shop.swirlit.dev`)", "Host(`shop.swirlit.dev`) && PathPrefix(`/api`)",
                    "Host(`shop.swirlit.dev`)&&Headers(`X-A`, `b`)", "Host(`shop.swirlit.dev`)\n",  # a YAML block ends in a newline
                    # Thoughty's canary: a || inside parentheses after the host cannot widen it.
                    "Host(`shop.swirlit.dev`) && (Path(`/api`) || PathPrefix(`/api/`)) && Header(`X-Canary`, `always`)",
                    "Host(`shop.swirlit.dev`) && !PathPrefix(`/admin`)", "Host(`shop.swirlit.dev`) && PathRegexp(`^/(a|b)$`)"]
        refused = ["PathPrefix(`/`)", "Host(`keycloak.swirlit.dev`)", "Host(`keycloak.swirlit.dev`) && PathPrefix(`/auth`)",
                   "Host(`shop.swirlit.dev`) || Host(`keycloak.swirlit.dev`)", "Host(`shop.swirlit.dev`) || PathPrefix(`/`)",
                   "HostRegexp(`.+`)", "Host(`Keycloak.swirlit.dev`)", "Host(`shop.swirlit.dev`, `keycloak.swirlit.dev`)",
                   "PathPrefix(`/auth`) && Host(`keycloak.swirlit.dev`)", "!Host(`shop.swirlit.dev`)",
                   "Host(`shop.swirlit.dev`) && Host(`grafana.swirlit.dev`)",
                   "Host(`shop.swirlit.dev`) && PathPrefix(`/a`) || PathPrefix(`/`)",
                   "Host(`shop.swirlit.dev`) && (Path(`/a`)) || PathPrefix(`/`)",
                   "Host(`shop.swirlit.dev`) && ((Path(`/a`)) || PathPrefix(`/`))",
                   "Host(`shop.swirlit.dev`) && (Path(`/a`) || Host(`keycloak.swirlit.dev`))"]
        for match in admitted:
            with self.subTest(match=match):
                self.assertTrue(self.allowed(route("IngressRoute", match)))
        for match in refused:
            with self.subTest(match=match):
                self.assertFalse(self.allowed(route("IngressRoute", "Host(`shop.swirlit.dev`)", match)))

    def test_tcp_routes_need_one_sni_host_and_udp_is_refused(self):
        self.assertTrue(self.allowed(route("IngressRouteTCP", "HostSNI(`db.shop.example`)")))
        for match in ("HostSNI(`*`)", "HostSNI(`keycloak.swirlit.dev`)", "Host(`db.shop.example`)", "ClientIP(`0.0.0.0/0`)"):
            with self.subTest(match=match):
                self.assertFalse(self.allowed(route("IngressRouteTCP", match)))
        self.assertFalse(self.allowed({"apiVersion": "traefik.io/v1alpha1", "kind": "IngressRouteUDP", "metadata": {"name": "u"},
                                       "spec": {"routes": [{"services": [{"name": "dns", "port": 53}]}]}}))

    def test_the_binding_denies_everywhere_but_the_platform_namespaces(self):
        self.assertEqual(["Deny"], BINDING["spec"]["validationActions"])
        self.assertEqual("Fail", POLICY["spec"]["failurePolicy"])
        self.assertEqual([{"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": ["infra", "corp"]}],
                         BINDING["spec"]["matchResources"]["namespaceSelector"]["matchExpressions"])

    def test_the_reserved_list_is_every_host_the_platform_routes(self):
        routed = {}
        for path in sorted((ROOT / "k8s").rglob("*.yaml")):
            if "charts" in path.parts or "templates" in path.parts:
                continue
            text = path.read_text()
            if "kind: Ingress" not in text:
                continue
            for doc in yaml.safe_load_all(text.replace("__PUBLIC_DOMAIN__", DOMAIN).replace("{{", "").replace("}}", "")):
                if not isinstance(doc, dict) or doc.get("kind") not in ("Ingress", "IngressRoute", "IngressRouteTCP"):
                    continue
                hosts = [r.get("host") for r in doc.get("spec", {}).get("rules", []) or []]
                hosts += [h for r in doc.get("spec", {}).get("routes", []) or [] for h in re.findall(r"Host(?:SNI)?\(`([^`]+)`\)", r["match"])]
                for host in hosts:
                    routed.setdefault(host, set()).add(doc["metadata"].get("namespace"))
        reserved = set(re.findall(r"'([a-z0-9-]+)'", POLICY["spec"]["variables"][0]["expression"]))
        self.assertEqual({f"{name}.{DOMAIN}" for name in reserved}, set(routed))
        self.assertLessEqual(set().union(*routed.values()), {"infra", "corp"})
        # The public DNS inventory (config/platform.env), which validate-manifests.py also ties to the Ingresses.
        defaults = dict(line.split("=", 1) for line in (ROOT / "config/platform.env").read_text().splitlines()
                        if "=" in line and not line.startswith("#"))
        self.assertEqual(set(defaults["DEFAULT_CLOUDFLARE_HOST_LABELS"].split(",")), reserved)


if __name__ == "__main__":
    unittest.main()
