#!/usr/bin/env python3
"""Verify BSI C5:2020 mappings across compliance catalog, Helm recording rules, and reports (TODO §66)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]


class BsiC5MappingTests(unittest.TestCase):
    def test_catalog_maps_every_control_to_bsi_c5_and_grundschutz(self) -> None:
        catalog = yaml.safe_load((ROOT / "k8s/files/compliance-controls.yaml").read_text(encoding="utf-8"))
        self.assertIn("bsi_c5", catalog["frameworks"])
        self.assertIn("bsi_grundschutz", catalog["frameworks"])
        for ctrl in catalog["controls"]:
            fws = ctrl.get("frameworks") or {}
            self.assertTrue(fws.get("bsi_c5"), f"{ctrl['id']} missing bsi_c5 mapping")
            self.assertTrue(fws.get("bsi_grundschutz"), f"{ctrl['id']} missing bsi_grundschutz mapping")

    def test_compliance_report_summarizes_bsi_c5_and_grundschutz(self) -> None:
        spec = importlib.util.spec_from_file_location("compliance_rep_c5", ROOT / "scripts/compliance-report.py")
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        catalog = yaml.safe_load((ROOT / "k8s/files/compliance-controls.yaml").read_text(encoding="utf-8"))

        class EmptyProm:
            def query(self, _expr):
                return {"result": []}

        results = mod.evaluate(catalog, EmptyProm())
        summary = mod.framework_summary(catalog, results)
        self.assertEqual(summary["bsi_c5"]["controls"], len(catalog["controls"]))
        self.assertEqual(summary["bsi_grundschutz"]["controls"], len(catalog["controls"]))
        self.assertGreater(summary["bsi_c5"]["no_evidence"] + summary["bsi_c5"]["manual"], 0)
        self.assertGreater(summary["bsi_grundschutz"]["no_evidence"] + summary["bsi_grundschutz"]["manual"], 0)

    def test_helm_renders_bsi_c5_and_grundschutz_recording_rules(self) -> None:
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
        self.assertIn("framework: bsi_c5", proc.stdout)
        self.assertIn("framework: bsi_grundschutz", proc.stdout)


if __name__ == "__main__":
    unittest.main()
