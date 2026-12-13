#!/usr/bin/env python3
"""Tests for opt-in Nextcloud (AGPL-3.0) and NocoDB (AGPL-3.0) Helm templates (TODO §40, §45)."""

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


class NextcloudAndNocoDbTemplateTests(unittest.TestCase):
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

    def test_nextcloud_opt_in_wires_s3_postgres_clamav_and_background_cron(self) -> None:
        self.assertEqual(self._render("templates/nextcloud.yaml"), [])
        docs = self._render("templates/nextcloud.yaml", {"files": {"nextcloud": {"enabled": True}}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ExternalSecret", "Service", "StatefulSet", "CronJob", "Ingress", "NetworkPolicy"})
        sts = by_kind["StatefulSet"]
        self.assertFalse(sts["spec"]["template"]["spec"]["hostUsers"])
        c = sts["spec"]["template"]["spec"]["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        env = {e["name"]: e["value"] for e in c["env"]}
        self.assertEqual(env["OBJECTSTORE_S3_SSL"], "true")
        self.assertEqual(env["NEXTCLOUD_UPDATE"], "0")
        cj = by_kind["CronJob"]
        self.assertEqual(cj["spec"]["concurrencyPolicy"], "Forbid")
        self.assertEqual(by_kind["Ingress"]["spec"]["rules"][0]["host"], "files.example.eu")

    def test_nocodb_opt_in_disables_telemetry_uses_ro_fs_and_keycloak_forward_auth(self) -> None:
        self.assertEqual(self._render("templates/nocodb.yaml"), [])
        docs = self._render("templates/nocodb.yaml", {"internalTools": {"nocodb": {"enabled": True}}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ExternalSecret", "Service", "StatefulSet", "Ingress", "NetworkPolicy"})
        sts = by_kind["StatefulSet"]
        self.assertFalse(sts["spec"]["template"]["spec"]["hostUsers"])
        c = sts["spec"]["template"]["spec"]["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        env = {e["name"]: e["value"] for e in c["env"]}
        self.assertEqual(env["NC_DISABLE_TELE"], "true")
        self.assertEqual(env["NC_INVITE_ONLY_SIGNUP"], "true")
        self.assertIn("platform-access-nocodb", by_kind["Ingress"]["metadata"]["annotations"]["traefik.ingress.kubernetes.io/router.middlewares"])
        self.assertEqual(by_kind["Ingress"]["spec"]["rules"][0]["host"], "tables.example.eu")


if __name__ == "__main__":
    unittest.main()
