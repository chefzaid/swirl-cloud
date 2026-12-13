#!/usr/bin/env python3
"""Tests for opt-in Mosquitto (EPL-2.0) and BookStack (MIT) Helm templates (ADR 0071, 0078)."""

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


class MosquittoAndBookStackTemplateTests(unittest.TestCase):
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

    def test_mosquitto_opt_in_enforces_no_anonymous_pss_restricted_and_zero_egress(self) -> None:
        self.assertEqual(self._render("templates/mosquitto.yaml"), [])
        docs = self._render("templates/mosquitto.yaml", {"iot": {"mosquitto": {"enabled": True}}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ExternalSecret", "ConfigMap", "Service", "StatefulSet", "NetworkPolicy"})
        conf = by_kind["ConfigMap"]["data"]["mosquitto.conf"]
        self.assertIn("allow_anonymous false", conf)
        self.assertIn("persistence true", conf)
        sts = by_kind["StatefulSet"]
        pod_spec = sts["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        c = pod_spec["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(by_kind["NetworkPolicy"]["spec"]["egress"], [])

    def test_bookstack_opt_in_wires_keycloak_oidc_group_sync_and_mariadb(self) -> None:
        self.assertEqual(self._render("templates/bookstack.yaml"), [])
        docs = self._render("templates/bookstack.yaml", {"bookstack": {"enabled": True}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ExternalSecret", "Service", "StatefulSet", "Ingress", "NetworkPolicy"})
        sts = by_kind["StatefulSet"]
        self.assertEqual(sts["metadata"]["namespace"], "corp")
        pod_spec = sts["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        c = pod_spec["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        env = {e["name"]: e["value"] for e in c["env"]}
        self.assertEqual(env["AUTH_METHOD"], "oidc")
        self.assertEqual(env["OIDC_USER_TO_GROUPS"], "true")
        self.assertEqual(env["OIDC_REMOVE_FROM_GROUPS"], "true")
        self.assertEqual(env["DB_HOST"], "mariadb.infra.svc.cluster.local:3306")
        self.assertEqual(by_kind["Ingress"]["spec"]["rules"][0]["host"], "wiki.example.eu")


if __name__ == "__main__":
    unittest.main()
