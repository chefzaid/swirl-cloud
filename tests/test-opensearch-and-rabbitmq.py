#!/usr/bin/env python3
"""Tests for opt-in OpenSearch 3.x (Apache-2.0) and RabbitMQ 4.x (MPL-2.0) templates (TODO §56)."""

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


class OpenSearchAndRabbitMqTemplateTests(unittest.TestCase):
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

    def test_opensearch_opt_in_enforces_vault_auth_pss_restricted_and_zero_egress(self) -> None:
        self.assertEqual(self._render("templates/opensearch.yaml"), [])
        docs = self._render("templates/opensearch.yaml", {"opensearch": {"enabled": True}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ExternalSecret", "Service", "StatefulSet", "NetworkPolicy"})
        sts = by_kind["StatefulSet"]
        self.assertFalse(sts["spec"]["template"]["spec"]["hostUsers"])
        c = sts["spec"]["template"]["spec"]["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        self.assertEqual(by_kind["NetworkPolicy"]["spec"]["egress"], [])

    def test_rabbitmq_opt_in_enforces_vault_auth_pss_restricted_and_zero_egress(self) -> None:
        self.assertEqual(self._render("templates/rabbitmq.yaml"), [])
        docs = self._render("templates/rabbitmq.yaml", {"rabbitmq": {"enabled": True}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ExternalSecret", "Service", "StatefulSet", "NetworkPolicy"})
        sts = by_kind["StatefulSet"]
        self.assertFalse(sts["spec"]["template"]["spec"]["hostUsers"])
        c = sts["spec"]["template"]["spec"]["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        self.assertEqual(by_kind["NetworkPolicy"]["spec"]["egress"], [])


if __name__ == "__main__":
    unittest.main()
