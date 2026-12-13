#!/usr/bin/env python3
"""Tests for opt-in Collabora Online 26.04.6.2.1 and FreeRADIUS 3.2.11 Helm templates (TODO §40, §48)."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent

BASE_VALUES = {
    "publicDomain": "example.eu",
    "internalDnsZone": "internal.example.eu",
    "gitopsRepositoryURL": "https://git.example.eu/platform/swirl-cloud.git",
    "cloudflareAccessTeamName": "example-team",
    "organizationName": "Example Org",
    "organizationSlug": "example-org",
    "tlsSecretName": "example-tls",
}


def render_template(template_name: str, extra: dict) -> list[dict]:
    values = {**BASE_VALUES, **extra}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=True) as fh:
        json.dump(values, fh)
        fh.flush()
        res = subprocess.run(
            [
                "helm",
                "template",
                "swirl-cloud",
                str(ROOT / "k8s"),
                "-f",
                fh.name,
                "--show-only",
                f"templates/{template_name}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    if res.returncode != 0:
        if "could not find template" in res.stderr or not res.stdout.strip():
            return []
        raise AssertionError(f"helm template failed: {res.stderr}")
    return [doc for doc in yaml.safe_load_all(res.stdout) if doc]


class CollaboraAndFreeRadiusTemplateTests(unittest.TestCase):
    def test_collabora_disabled_by_default_and_zero_external_egress(self) -> None:
        self.assertEqual(render_template("collabora.yaml", {}), [])
        docs = render_template("collabora.yaml", {"office": {"collabora": {"enabled": True}}})
        kinds = {d["kind"] for d in docs}
        self.assertTrue({"ExternalSecret", "ServiceAccount", "Deployment", "Service", "Ingress", "NetworkPolicy"}.issubset(kinds))

        dep = next(d for d in docs if d["kind"] == "Deployment")
        pod_spec = dep["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])
        c = pod_spec["containers"][0]
        self.assertIn("docker.io/collabora/code:26.04.6.2.1@sha256:", c["image"])
        env = {e["name"]: e.get("value") for e in c["env"]}
        self.assertEqual(env["aliasgroup1"], "https://files.example.eu:443")
        self.assertEqual(env["DONT_GEN_SSL_CERT"], "true")

        ing = next(d for d in docs if d["kind"] == "Ingress")
        self.assertEqual(ing["spec"]["rules"][0]["host"], "office.example.eu")

        np = next(d for d in docs if d["kind"] == "NetworkPolicy")
        self.assertNotIn("0.0.0.0/0", yaml.safe_dump(np))

    def test_freeradius_disabled_by_default_and_rfc1918_udp_scoped(self) -> None:
        self.assertEqual(render_template("freeradius.yaml", {}), [])
        docs = render_template("freeradius.yaml", {"equipmentAuth": {"freeradius": {"enabled": True}}})
        kinds = {d["kind"] for d in docs}
        self.assertTrue({"ExternalSecret", "ServiceAccount", "Deployment", "Service", "NetworkPolicy"}.issubset(kinds))

        dep = next(d for d in docs if d["kind"] == "Deployment")
        pod_spec = dep["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])
        c = pod_spec["containers"][0]
        self.assertIn("docker.io/freeradius/freeradius-server:3.2.11-alpine@sha256:", c["image"])
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        ports = {(p["containerPort"], p["protocol"]) for p in c["ports"]}
        self.assertEqual(ports, {(1812, "UDP"), (1813, "UDP")})

        np = next(d for d in docs if d["kind"] == "NetworkPolicy")
        self.assertNotIn("0.0.0.0/0", yaml.safe_dump(np))


if __name__ == "__main__":
    unittest.main()
