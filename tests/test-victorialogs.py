#!/usr/bin/env python3
"""Tests for opt-in VictoriaLogs (Apache-2.0) lightweight log store template (ADR 0049, TODO §32, §63)."""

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


class VictoriaLogsTemplateTests(unittest.TestCase):
    def _render(self, extra: dict | None = None) -> list[dict]:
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
                    "--show-only", "templates/victorialogs.yaml",
                ],
                capture_output=True, text=True, check=False,
            )
        if proc.returncode != 0:
            if "could not find template" in proc.stderr or not proc.stdout.strip():
                return []
            self.fail(proc.stderr)
        return [d for d in yaml.safe_load_all(proc.stdout) if d]

    def test_opt_in_default_off_and_renders_pss_restricted_zero_egress(self) -> None:
        self.assertEqual(self._render(), [])
        docs = self._render({"victoriaLogs": {"enabled": True, "retentionPeriod": "45d", "storageSize": "15Gi"}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"Service", "StatefulSet", "NetworkPolicy"})

        sts = by_kind["StatefulSet"]
        pod_spec = sts["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        self.assertFalse(pod_spec["automountServiceAccountToken"])
        c = pod_spec["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        self.assertIn("-retentionPeriod=45d", c["args"])
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        self.assertFalse(c["securityContext"]["allowPrivilegeEscalation"])
        self.assertEqual(c["securityContext"]["capabilities"]["drop"], ["ALL"])

        np = by_kind["NetworkPolicy"]
        self.assertEqual(np["spec"]["egress"], [])
        # Reject invalid retentionPeriod flag injection
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump({"publicDomain": "example.eu", "internalDnsZone": "internal.example.eu",
                       "gitopsRepositoryURL": "https://example.eu/swirl-cloud.git",
                       "cloudflareAccessTeamName": "team", "organizationName": "Example",
                       "organizationSlug": "example", "tlsSecretName": "example-tls",
                       "victoriaLogs": {"enabled": True, "retentionPeriod": "30d -httpListenAddr=0.0.0.0:1"}}, f)
            f.flush()
            proc = subprocess.run(
                ["helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--namespace", "infra",
                 "--values", f.name, "--show-only", "templates/victorialogs.yaml"],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("victoriaLogs.retentionPeriod", proc.stderr)

    def test_registered_apache2_in_third_party_licences(self) -> None:
        lic = yaml.safe_load((ROOT / "config/third-party-licences.yaml").read_text(encoding="utf-8"))
        entries = {c["name"]: c for c in lic.get("components") or lic.get("images") or []}
        self.assertIn("docker.io/victoriametrics/victoria-logs", entries)
        self.assertEqual(entries["docker.io/victoriametrics/victoria-logs"]["licence"], "Apache-2.0")


if __name__ == "__main__":
    unittest.main()
