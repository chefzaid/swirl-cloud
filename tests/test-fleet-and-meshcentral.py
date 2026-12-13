#!/usr/bin/env python3
"""Tests for opt-in FleetDM (MIT) and MeshCentral (Apache-2.0) Helm templates (ADR 0060, 0064)."""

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


class FleetAndMeshCentralTemplateTests(unittest.TestCase):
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

    def test_fleet_opt_in_enforces_ro_fs_json_logs_and_digest_pin(self) -> None:
        self.assertEqual(self._render("templates/fleet.yaml"), [])
        docs = self._render("templates/fleet.yaml", {"devicePosture": {"fleet": {"enabled": True}}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ExternalSecret", "Service", "Deployment", "Ingress", "NetworkPolicy"})
        dep = by_kind["Deployment"]
        pod_spec = dep["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        c = pod_spec["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        env = {e["name"]: e["value"] for e in c["env"]}
        self.assertEqual(env["FLEET_LOGGING_JSON"], "true")
        self.assertEqual(by_kind["Ingress"]["spec"]["rules"][0]["host"], "fleet.example.eu")

    def test_meshcentral_opt_in_enforces_consent_recording_and_disabled_self_update(self) -> None:
        self.assertEqual(self._render("templates/meshcentral.yaml"), [])
        docs = self._render("templates/meshcentral.yaml", {"remoteAssistance": {"meshcentral": {"enabled": True}}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ExternalSecret", "ConfigMap", "Service", "StatefulSet", "Ingress", "NetworkPolicy"})
        cfg = json.loads(by_kind["ConfigMap"]["data"]["config.json"])
        self.assertFalse(cfg["settings"]["selfUpdate"])
        self.assertFalse(cfg["domains"][""]["newAccounts"])
        self.assertEqual(cfg["domains"][""]["userConsentFlags"], 7)
        self.assertIn("sessionRecording", cfg["domains"][""])
        sts = by_kind["StatefulSet"]
        self.assertFalse(sts["spec"]["template"]["spec"]["hostUsers"])
        self.assertRegex(sts["spec"]["template"]["spec"]["containers"][0]["image"], DIGEST_RE)
        self.assertEqual(by_kind["Ingress"]["spec"]["rules"][0]["host"], "assist.example.eu")


if __name__ == "__main__":
    unittest.main()
