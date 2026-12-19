#!/usr/bin/env python3
"""Tests for opt-in MariaDB 11.8 LTS Helm template and Matomo CNIL exemption validator (TODO §48, §53)."""

import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import matomo_cnil as mc  # noqa: E402

DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")


class MariaDbAndMatomoTests(unittest.TestCase):
    def _render(self, extra: dict | None = None) -> list[dict]:
        vals = {
            "publicDomain": "example.com",
            "internalDnsZone": "internal.example.com",
            "gitopsRepositoryURL": "https://example.com/swirl-cloud.git",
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
                    "--show-only", "templates/mariadb.yaml",
                ],
                capture_output=True, text=True, check=False,
            )
        if proc.returncode != 0:
            if "could not find template" in proc.stderr or not proc.stdout.strip():
                return []
            self.fail(proc.stderr)
        return [d for d in yaml.safe_load_all(proc.stdout) if d]

    def test_mariadb_is_opt_in_and_renders_pss_restricted_vault_backed_statefulset(self):
        self.assertEqual(self._render(), [])
        docs = self._render({"mariadb": {"enabled": True, "storageSize": "20Gi"}})
        by_kind = {d["kind"]: d for d in docs}
        self.assertEqual(set(by_kind), {"ExternalSecret", "Service", "StatefulSet", "NetworkPolicy"})

        sts = by_kind["StatefulSet"]
        pod_spec = sts["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["hostUsers"])
        self.assertFalse(pod_spec["automountServiceAccountToken"])
        c = pod_spec["containers"][0]
        self.assertRegex(c["image"], DIGEST_RE)
        self.assertIn("docker.io/library/mariadb:11.8.5@", c["image"])
        self.assertTrue(c["securityContext"]["readOnlyRootFilesystem"])
        self.assertFalse(c["securityContext"]["allowPrivilegeEscalation"])
        self.assertEqual(c["securityContext"]["capabilities"]["drop"], ["ALL"])
        self.assertEqual(sts["spec"]["volumeClaimTemplates"][0]["spec"]["resources"]["requests"]["storage"], "20Gi")
        self.assertEqual(by_kind["NetworkPolicy"]["spec"]["egress"], [])

    def test_matomo_cnil_exemption_validator_enforces_all_seven_conditions(self):
        ok = mc.validate_cnil_exemption(mc.recommended_cnil_matomo_config())
        self.assertTrue(ok["exempt_eligible"], ok["violations"])

        bad_cfg = {
            **mc.recommended_cnil_matomo_config(),
            "cross_site_tracking": True,
            "ip_address_mask_length": 1,
            "cookie_lifetime_days": 400,
            "cookie_auto_extend": True,
            "data_retention_days": 800,
            "opt_out_enabled": False,
            "enabled_plugins": ["CoreHome", "HeatmapSessionRecording", "Funnels"],
        }
        bad = mc.validate_cnil_exemption(bad_cfg)
        self.assertFalse(bad["exempt_eligible"])
        self.assertEqual(len(bad["violations"]), 7)

        # Case-variant non-exempt plugins and bool numeric fields must also fail
        tricky_cfg = {
            **mc.recommended_cnil_matomo_config(),
            "cookie_lifetime_days": True,
            "data_retention_days": True,
            "enabled_plugins": ["CoreHome", " heatmapsessionrecording "],
        }
        tricky = mc.validate_cnil_exemption(tricky_cfg)
        self.assertFalse(tricky["exempt_eligible"])
        self.assertEqual(len(tricky["violations"]), 3)

        # String "false" booleans and bare-string enabled_plugins must fail closed
        string_bypass = {
            **mc.recommended_cnil_matomo_config(),
            "single_publisher_only": "false",
            "opt_out_enabled": "false",
            "cookie_auto_extend": "false",
            "enabled_plugins": "HeatmapSessionRecording",
        }
        bypass_res = mc.validate_cnil_exemption(string_bypass)
        self.assertFalse(bypass_res["exempt_eligible"])
        self.assertEqual(len(bypass_res["violations"]), 4)


if __name__ == "__main__":
    unittest.main()
