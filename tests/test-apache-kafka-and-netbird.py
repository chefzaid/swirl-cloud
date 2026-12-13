#!/usr/bin/env python3
"""Tests for opt-in ASF Apache Kafka 4.x (Apache-2.0) and NetBird (BSD-3-Clause) templates."""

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


class ApacheKafkaAndNetBirdTemplateTests(unittest.TestCase):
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

    def test_apache_kafka_opt_in_enforces_kraft_ignore_formatted_and_ro_fs(self) -> None:
        self.assertEqual(self._render("templates/apache-kafka.yaml"), [])
        docs = self._render("templates/apache-kafka.yaml", {"apacheKafka": {"enabled": True}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ConfigMap", "Service", "StatefulSet", "NetworkPolicy"})
        cm = by_kind["ConfigMap"]["data"]
        self.assertIn("--ignore-formatted", cm["start.sh"])
        self.assertIn("auto.create.topics.enable=false", cm["server.properties"])
        sts = by_kind["StatefulSet"]
        self.assertFalse(sts["spec"]["template"]["spec"]["hostUsers"])
        c = sts["spec"]["template"]["spec"]["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])

    def test_netbird_opt_in_enforces_keycloak_oidc_no_anonymous_metrics_and_ro_fs(self) -> None:
        self.assertEqual(self._render("templates/netbird.yaml"), [])
        docs = self._render("templates/netbird.yaml", {"vpn": {"netbird": {"enabled": True}}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ExternalSecret", "ConfigMap", "Service", "Deployment", "Ingress", "NetworkPolicy"})
        cfg = json.loads(by_kind["ConfigMap"]["data"]["management.json"])
        self.assertTrue(cfg["DisableAnonymousMetrics"])
        self.assertIn("keycloak.example.eu/auth/realms/example", cfg["HttpConfig"]["AuthIssuer"])
        dep = by_kind["Deployment"]
        self.assertFalse(dep["spec"]["template"]["spec"]["hostUsers"])
        c = dep["spec"]["template"]["spec"]["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(by_kind["Ingress"]["spec"]["rules"][0]["host"], "vpn.example.eu")


if __name__ == "__main__":
    unittest.main()
