#!/usr/bin/env python3
"""Tests for opt-in Garage (AGPL-3.0, France EU) and Grist (Apache-2.0) templates (ADR 0048, TODO §54, §56)."""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")


class GarageAndGristTemplateTests(unittest.TestCase):
    def _render(self, template: str, extra: dict | None = None) -> list[dict]:
        vals = {
            "publicDomain": "example.eu",
            "internalDnsZone": "internal.example.eu",
            "gitopsRepositoryURL": "https://example.eu/swirl-cloud.git",
            "cloudflareAccessTeamName": "team",
            "organizationName": "Example",
            "organizationSlug": "example",
            "tlsSecretName": "example-tls",
        }
        if extra:
            vals.update(extra)
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump(vals, f)
            f.flush()
            proc = subprocess.run(
                [
                    "helm", "template", "swirl-cloud", str(ROOT / "k8s"),
                    "--namespace", "infra", "--values", f.name,
                    "--show-only", template,
                ],
                capture_output=True, text=True, check=False,
            )
        if proc.returncode != 0:
            if "could not find template" in proc.stderr or not proc.stdout.strip():
                return []
            self.fail(proc.stderr)
        return [d for d in yaml.safe_load_all(proc.stdout) if d]

    def test_garage_opt_in_enforces_ro_fs_s3_config_and_digest_pin(self) -> None:
        self.assertEqual(self._render("templates/garage.yaml"), [])
        docs = self._render("templates/garage.yaml", {"objectStorage": {"garage": {"enabled": True, "replicationFactor": 3}}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ExternalSecret", "ConfigMap", "Service", "StatefulSet", "Ingress", "NetworkPolicy"})
        toml = by_kind["ConfigMap"]["data"]["garage.toml"]
        self.assertIn("replication_factor = 3", toml)
        self.assertIn('root_domain = ".s3.example.eu"', toml)
        sts = by_kind["StatefulSet"]
        self.assertEqual(sts["spec"]["replicas"], 3)
        pod_spec = sts["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        c = pod_spec["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        self.assertEqual(c["command"], ["/garage"])
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(by_kind["Ingress"]["spec"]["rules"][0]["host"], "s3.example.eu")

    def test_grist_opt_in_enforces_oidc_pyodide_sandbox_and_telemetry_off(self) -> None:
        self.assertEqual(self._render("templates/grist.yaml"), [])
        docs = self._render("templates/grist.yaml", {"grist": {"enabled": True}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ExternalSecret", "Service", "StatefulSet", "Ingress", "NetworkPolicy"})
        sts = by_kind["StatefulSet"]
        pod_spec = sts["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        c = pod_spec["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        env = {e["name"]: e["value"] for e in c["env"]}
        self.assertEqual(env["GRIST_TELEMETRY_LEVEL"], "off")
        self.assertEqual(env["GRIST_ANON_PLAYGROUND"], "false")
        self.assertEqual(env["GRIST_SANDBOX_FLAVOR"], "pyodide")
        self.assertEqual(env["GRIST_OIDC_IDP_CLIENT_ID"], "grist")
        self.assertEqual(by_kind["Ingress"]["spec"]["rules"][0]["host"], "grist.example.eu")
        # Traefik ingress selector must target infra/traefik, not kube-system
        ingress_from = by_kind["NetworkPolicy"]["spec"]["ingress"][0]["from"]
        self.assertEqual(ingress_from[0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"], "infra")
        self.assertEqual(ingress_from[0]["podSelector"]["matchLabels"]["app.kubernetes.io/name"], "traefik")
        # Reject TOML injection in garage.region
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump({"publicDomain": "example.eu", "internalDnsZone": "internal.example.eu",
                       "gitopsRepositoryURL": "https://example.eu/swirl-cloud.git",
                       "cloudflareAccessTeamName": "team", "organizationName": "Example",
                       "organizationSlug": "example", "tlsSecretName": "example-tls",
                       "objectStorage": {"garage": {"enabled": True, "region": 'eu-west-1"\n[admin]'}}}, f)
            f.flush()
            proc = subprocess.run(
                ["helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--namespace", "infra",
                 "--values", f.name, "--show-only", "templates/garage.yaml"],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("objectStorage.garage.region", proc.stderr)


if __name__ == "__main__":
    unittest.main()
