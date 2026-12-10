#!/usr/bin/env python3
"""ACME certificates (k8s/templates/acme-certificates.yaml, ADR 0042): nothing
renders unless tlsSource is acme; then one ClusterIssuer and, per namespace, one
Certificate for tlsSecretName naming exactly the hosts that namespace's rendered
Ingresses serve with it, and outside infra a policy letting Traefik reach the
HTTP-01 solver only. A non-HTTPS directory or a malformed email fails the render."""
from pathlib import Path
import subprocess
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
BASE = "publicDomain=example.com,internalDnsZone=internal.example.com,gitopsRepositoryURL=https://example.com/repo.git,cloudflareAccessTeamName=example"


def render(*settings):
    result = subprocess.run(["helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--set", ",".join((BASE, *settings))],
                            capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(result.stderr)
    return [doc for doc in yaml.safe_load_all(result.stdout) if doc]


def ingress_hosts(docs, secret):
    hosts = {}
    for doc in docs:
        if doc["kind"] == "Ingress":
            for tls in doc["spec"].get("tls", []):
                if tls.get("secretName") == secret:
                    hosts.setdefault(doc["metadata"].get("namespace", "infra"), set()).update(tls["hosts"])
    return hosts


class AcmeCertificates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.off = render("appsEnabled=true")
        cls.on = render("appsEnabled=true", "tlsSource=acme")
        cls.on_without_apps = render("appsEnabled=false", "tlsSource=acme")

    def of_kind(self, docs, kind):
        return [doc for doc in docs if doc["kind"] == kind]

    def test_off_by_default(self):
        for kind in ("ClusterIssuer", "Certificate"):
            self.assertEqual([], self.of_kind(self.off, kind))
        self.assertFalse(any(doc["metadata"]["name"] == "acme-http01-solver" for doc in self.off))

    def test_one_certificate_per_namespace_for_exactly_its_hosts(self):
        for docs in (self.on, self.on_without_apps):
            certificates = {doc["metadata"]["namespace"]: doc for doc in self.of_kind(docs, "Certificate")}
            expected = ingress_hosts(docs, "example-com-tls")
            self.assertTrue(expected.get("infra"))
            self.assertEqual(set(expected), set(certificates))
            for namespace, hosts in expected.items():
                spec = certificates[namespace]["spec"]
                self.assertEqual(sorted(hosts), spec["dnsNames"], namespace)
                self.assertEqual("example-com-tls", spec["secretName"])
                self.assertEqual({"kind": "ClusterIssuer", "name": "swirl-cloud-acme"}, spec["issuerRef"])
        self.assertNotIn("corp", {doc["metadata"]["namespace"] for doc in self.of_kind(self.on_without_apps, "Certificate")})

    def test_the_issuer(self):
        [issuer] = self.of_kind(self.on, "ClusterIssuer")
        acme = issuer["spec"]["acme"]
        self.assertEqual("https://acme-v02.api.letsencrypt.org/directory", acme["server"])
        self.assertNotIn("email", acme)
        self.assertEqual("traefik", acme["solvers"][0]["http01"]["ingress"]["ingressClassName"])
        staging = render("tlsSource=acme", "tlsAcmeServer=https://acme-staging-v02.api.letsencrypt.org/directory",
                         "tlsAcmeEmail=ops@example.com")
        acme = self.of_kind(staging, "ClusterIssuer")[0]["spec"]["acme"]
        self.assertEqual(("https://acme-staging-v02.api.letsencrypt.org/directory", "ops@example.com"), (acme["server"], acme["email"]))

    def test_traefik_reaches_the_solver_outside_infra_only(self):
        policies = {doc["metadata"]["namespace"]: doc for doc in self.on
                    if doc["kind"] == "NetworkPolicy" and doc["metadata"]["name"] == "acme-http01-solver"}
        self.assertEqual({"corp"}, set(policies))
        spec = policies["corp"]["spec"]
        self.assertEqual({"acme.cert-manager.io/http01-solver": "true"}, spec["podSelector"]["matchLabels"])
        self.assertEqual([{"port": 8089, "protocol": "TCP"}], spec["ingress"][0]["ports"])
        self.assertEqual({"app.kubernetes.io/name": "traefik"}, spec["ingress"][0]["from"][0]["podSelector"]["matchLabels"])

    def test_bad_inputs_fail(self):
        for setting, message in (("tlsAcmeServer=http://acme.example/directory", "tlsAcmeServer must"),
                                 ("tlsAcmeEmail=not-an-address", "tlsAcmeEmail must")):
            with self.subTest(setting=setting), self.assertRaisesRegex(RuntimeError, message):
                render("tlsSource=acme", setting)


if __name__ == "__main__":
    unittest.main()
