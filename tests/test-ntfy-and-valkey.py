#!/usr/bin/env python3
"""Tests for opt-in self-hosted ntfy (Apache-2.0) and Valkey 8.1 (BSD-3-Clause) templates."""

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


class NtfyAndValkeyTemplateTests(unittest.TestCase):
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

    def test_ntfy_opt_in_enforces_deny_all_and_zero_external_egress(self) -> None:
        self.assertEqual(self._render("templates/ntfy.yaml"), [])
        docs = self._render("templates/ntfy.yaml", {"notifications": {"ntfy": {"enabled": True}}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"Service", "StatefulSet", "Ingress", "NetworkPolicy"})
        sts = by_kind["StatefulSet"]
        pod_spec = sts["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        self.assertFalse(pod_spec["automountServiceAccountToken"])
        c = pod_spec["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        env = {e["name"]: e["value"] for e in c["env"]}
        self.assertEqual(env["NTFY_AUTH_DEFAULT_ACCESS"], "deny-all")
        self.assertEqual(env["NTFY_ENABLE_SIGNUP"], "false")
        self.assertEqual(env["NTFY_UPSTREAM_BASE_URL"], "")
        self.assertEqual(by_kind["NetworkPolicy"]["spec"]["egress"], [])
        self.assertEqual(by_kind["Ingress"]["spec"]["rules"][0]["host"], "notify.example.eu")

    def test_valkey_opt_in_enforces_vault_auth_pss_restricted_and_zero_egress(self) -> None:
        self.assertEqual(self._render("templates/valkey.yaml"), [])
        docs = self._render("templates/valkey.yaml", {"valkey": {"enabled": True, "maxmemory": "512mb"}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ExternalSecret", "Service", "StatefulSet", "NetworkPolicy"})
        sts = by_kind["StatefulSet"]
        pod_spec = sts["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        c = pod_spec["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        self.assertIn("--maxmemory 512mb", "\n".join(c["command"]))
        self.assertEqual(by_kind["NetworkPolicy"]["spec"]["egress"], [])
        # Reject shell injection in valkey.maxmemory
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump({"publicDomain": "example.eu", "internalDnsZone": "internal.example.eu",
                       "gitopsRepositoryURL": "https://example.eu/swirl-cloud.git",
                       "cloudflareAccessTeamName": "team", "organizationName": "Example",
                       "organizationSlug": "example", "tlsSecretName": "example-tls",
                       "valkey": {"enabled": True, "maxmemory": "256mb; id"}}, f)
            f.flush()
            proc = subprocess.run(
                ["helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--namespace", "infra",
                 "--values", f.name, "--show-only", "templates/valkey.yaml"],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("valkey.maxmemory", proc.stderr)


if __name__ == "__main__":
    unittest.main()
