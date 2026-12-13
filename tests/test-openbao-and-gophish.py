#!/usr/bin/env python3
"""Tests for opt-in OpenBao (MPL-2.0) and GoPhish (MIT) Helm templates (TODO §32, §36)."""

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


class OpenBaoAndGoPhishTemplateTests(unittest.TestCase):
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

    def test_openbao_opt_in_enforces_raft_ro_fs_and_digest_pin(self) -> None:
        self.assertEqual(self._render("templates/openbao.yaml"), [])
        docs = self._render("templates/openbao.yaml", {"openbao": {"enabled": True}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ConfigMap", "Service", "StatefulSet", "NetworkPolicy"})
        hcl = by_kind["ConfigMap"]["data"]["openbao.hcl"]
        self.assertIn('storage "raft"', hcl)
        self.assertIn("disable_mlock = true", hcl)
        sts = by_kind["StatefulSet"]
        self.assertFalse(sts["spec"]["template"]["spec"]["hostUsers"])
        c = sts["spec"]["template"]["spec"]["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])

    def test_gophish_opt_in_enforces_keycloak_admin_gate_and_mail_relay_only_egress(self) -> None:
        self.assertEqual(self._render("templates/gophish.yaml"), [])
        docs = self._render("templates/gophish.yaml", {"securityAwareness": {"gophish": {"enabled": True}}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ConfigMap", "Service", "StatefulSet", "Ingress", "NetworkPolicy"})
        sts = by_kind["StatefulSet"]
        self.assertFalse(sts["spec"]["template"]["spec"]["hostUsers"])
        c = sts["spec"]["template"]["spec"]["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        self.assertIn("platform-access-gophish", by_kind["Ingress"]["metadata"]["annotations"]["traefik.ingress.kubernetes.io/router.middlewares"])
        self.assertEqual(by_kind["Ingress"]["spec"]["rules"][0]["host"], "awareness.example.eu")
        # Egress allows DNS + mail-relay only
        egress_ports = {p["port"] for rule in by_kind["NetworkPolicy"]["spec"]["egress"] for p in rule["ports"]}
        self.assertEqual(egress_ports, {53, 25})


if __name__ == "__main__":
    unittest.main()
