#!/usr/bin/env python3
"""Tests for config/ai-models.yaml and scripts/lib/ai_model_catalogue.py (TODO §58)."""

import copy
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import ai_model_catalogue as amc  # noqa: E402


class AiModelCatalogueTests(unittest.TestCase):
    def test_catalogue_validates_and_renders_airgapped_serving_manifests(self):
        models = amc.load_and_validate_models()
        self.assertIn("mistral-small-3.1-24b", models)
        self.assertIn("research-eval-7b-nc", models)

        docs = amc.render_airgapped_model_deployment(
            "mistral-small-3.1-24b",
            org_id="acme",
            project_id="ai",
            quantization="q4_k_m",
            commercial_project=True,
            allowed_models=["mistral-small-3.1-24b", "bge-m3-embeddings"],
            available_vram_gib=24,
            air_gapped=True,
        )
        self.assertEqual([d["kind"] for d in docs], ["Deployment", "NetworkPolicy"])
        dep, netpol = docs
        self.assertFalse(dep["spec"]["template"]["spec"]["hostUsers"])
        env = {e["name"]: e["value"] for e in dep["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual(env["HF_HUB_OFFLINE"], "1")
        self.assertEqual(env["TRANSFORMERS_OFFLINE"], "1")
        self.assertTrue(env["SWIRL_MODEL_MIRROR_URI"].startswith("s3://"))
        self.assertEqual(len(env["SWIRL_MODEL_EXPECTED_SHA256"]), 64)
        self.assertEqual(netpol["spec"]["policyTypes"], ["Ingress", "Egress"])

    def test_commercial_project_refuses_non_commercial_model_while_research_allows(self):
        with self.assertRaises(amc.ModelPolicyError):
            amc.render_airgapped_model_deployment(
                "research-eval-7b-nc",
                org_id="acme",
                project_id="prod",
                quantization="q4_k_m",
                commercial_project=True,
            )
        # Non-commercial research project is permitted when explicitly opted out of commercial_project.
        docs = amc.render_airgapped_model_deployment(
            "research-eval-7b-nc",
            org_id="uni-lab",
            project_id="research",
            quantization="q4_k_m",
            commercial_project=False,
        )
        self.assertEqual(len(docs), 2)

    def test_allowlist_vram_airgap_and_nc_mislabelling_guards(self):
        with self.assertRaises(amc.ModelPolicyError):
            amc.render_airgapped_model_deployment(
                "qwen2.5-coder-14b", org_id="acme", project_id="ai",
                allowed_models=["mistral-small-3.1-24b"],
            )
        with self.assertRaises(amc.ModelPolicyError):
            amc.render_airgapped_model_deployment(
                "mistral-small-3.1-24b", org_id="acme", project_id="ai",
                quantization="fp16", available_vram_gib=24,
            )
        with self.assertRaises(amc.ModelPolicyError):
            amc.render_airgapped_model_deployment(
                "mistral-small-3.1-24b", org_id="acme", project_id="ai",
                air_gapped=True, local_mirror_s3_uri="https://huggingface.co/mistral",
            )

        models = amc.load_and_validate_models()
        bad = copy.deepcopy(models["research-eval-7b-nc"])
        bad["commercialUseAllowed"] = True
        with self.assertRaises(amc.ModelPolicyError):
            amc.validate_model_entry(bad)

        # DNS label validation, bool VRAM rejection, and S3 mirror traversal checks
        with self.assertRaises(amc.ModelPolicyError):
            amc.render_airgapped_model_deployment(
                "mistral-small-3.1-24b", org_id="../kube-system", project_id="ai"
            )
        with self.assertRaises(amc.ModelPolicyError):
            amc.render_airgapped_model_deployment(
                "mistral-small-3.1-24b", org_id="acme", project_id="ai", available_vram_gib=True
            )
        with self.assertRaises(amc.ModelPolicyError):
            amc.render_airgapped_model_deployment(
                "mistral-small-3.1-24b", org_id="acme", project_id="ai",
                air_gapped=True, local_mirror_s3_uri="s3://bucket/../other/model",
            )
        with self.assertRaises(amc.ModelPolicyError):
            amc.render_airgapped_model_deployment(
                "mistral-small-3.1-24b", org_id="acme", project_id="ai",
                allowed_models="mistral-small-3.1-24b",
            )
        with self.assertRaises(amc.ModelPolicyError):
            amc.render_airgapped_model_deployment(
                "mistral-small-3.1-24b", org_id="acme", project_id="ai",
                commercial_project="false",
            )


if __name__ == "__main__":
    unittest.main()
