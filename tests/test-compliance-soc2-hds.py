#!/usr/bin/env python3
"""Verify SOC 2 Trust Services Criteria and French HDS mappings across catalog, Helm rules and compliance reports (TODO §60)."""

import importlib.util
from pathlib import Path
import subprocess
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]


class Soc2AndHdsMappingTests(unittest.TestCase):
    def test_catalog_maps_every_control_to_soc2_and_hds(self):
        catalog = yaml.safe_load((ROOT / "k8s/files/compliance-controls.yaml").read_text(encoding="utf-8"))
        self.assertIn("soc2", catalog["frameworks"])
        self.assertIn("hds", catalog["frameworks"])
        for ctrl in catalog["controls"]:
            fws = ctrl.get("frameworks") or {}
            self.assertTrue(fws.get("soc2"), f"{ctrl['id']} missing soc2 mapping")
            self.assertTrue(fws.get("hds"), f"{ctrl['id']} missing hds mapping")

    def test_compliance_report_summarizes_soc2_and_hds(self):
        spec = importlib.util.spec_from_file_location("compliance_rep", ROOT / "scripts/compliance-report.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        catalog = yaml.safe_load((ROOT / "k8s/files/compliance-controls.yaml").read_text(encoding="utf-8"))

        class EmptyProm:
            def query(self, _expr):
                return {"result": []}

        results = mod.evaluate(catalog, EmptyProm())
        summary = mod.framework_summary(catalog, results)
        self.assertEqual(summary["soc2"]["controls"], len(catalog["controls"]))
        self.assertEqual(summary["hds"]["controls"], len(catalog["controls"]))
        # Controls without evidence are explicitly counted (not masked as passing).
        self.assertGreater(summary["soc2"]["no_evidence"] + summary["soc2"]["manual"], 0)
        self.assertGreater(summary["hds"]["no_evidence"] + summary["hds"]["manual"], 0)

    def test_helm_renders_soc2_and_hds_requirement_recording_rules(self):
        import json
        import tempfile
        base = {
            "publicDomain": "example.com",
            "internalDnsZone": "internal.example.com",
            "gitopsRepositoryURL": "https://example.com/swirl-cloud.git",
            "cloudflareAccessTeamName": "team",
            "organizationName": "Example",
            "organizationSlug": "example",
            "tlsSecretName": "example-origin-tls",
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump(base, f)
            f.flush()
            proc = subprocess.run(
                [
                    "helm", "template", "swirl-cloud", str(ROOT / "k8s"),
                    "--namespace", "infra", "--values", f.name,
                    "--show-only", "templates/resources.yaml",
                ],
                capture_output=True, text=True, check=False,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("framework: soc2", proc.stdout)
        self.assertIn("framework: hds", proc.stdout)


if __name__ == "__main__":
    unittest.main()
