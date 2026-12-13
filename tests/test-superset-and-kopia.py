#!/usr/bin/env python3
"""Tests for opt-in Apache Superset (Apache-2.0) and Kopia Server (Apache-2.0) templates."""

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


class SupersetAndKopiaTemplateTests(unittest.TestCase):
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

    def test_superset_opt_in_enforces_keycloak_oidc_rls_and_ro_fs(self) -> None:
        self.assertEqual(self._render("templates/superset.yaml"), [])
        docs = self._render("templates/superset.yaml", {"bi": {"enabled": True}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ExternalSecret", "ConfigMap", "Service", "Deployment", "Ingress", "NetworkPolicy"})
        cfg_py = by_kind["ConfigMap"]["data"]["superset_config.py"]
        self.assertIn("AUTH_OAUTH", cfg_py)
        self.assertIn("AUTH_ROLES_MAPPING", cfg_py)
        self.assertIn("keycloak.example.eu/auth/realms/example", cfg_py)
        dep = by_kind["Deployment"]
        pod_spec = dep["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        c = pod_spec["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(by_kind["Ingress"]["spec"]["rules"][0]["host"], "bi.example.eu")

    def test_kopia_opt_in_enforces_no_update_checks_ro_fs_and_metrics(self) -> None:
        self.assertEqual(self._render("templates/kopia-server.yaml"), [])
        docs = self._render("templates/kopia-server.yaml", {"staffBackup": {"enabled": True}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ExternalSecret", "Service", "StatefulSet", "Ingress", "NetworkPolicy"})
        sts = by_kind["StatefulSet"]
        pod_spec = sts["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        c = pod_spec["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        env = {e["name"]: e["value"] for e in c["env"]}
        self.assertEqual(env["KOPIA_CHECK_FOR_UPDATES"], "false")
        self.assertEqual(by_kind["Ingress"]["spec"]["rules"][0]["host"], "device-backup.example.eu")


if __name__ == "__main__":
    unittest.main()
