#!/usr/bin/env python3
"""Tests for Sovereign AI Gateway policy & EU AI Act Art. 50/Annex III engine."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import ai_gateway_policy as aigw  # noqa: E402


class AiGatewayPolicyTest(unittest.TestCase):
    def test_pins_confidential_to_local_enforces_budgets_art50_and_annex_iii(self):
        gw = aigw.SovereignAiGateway(
            [
                aigw.register_model(
                    model_id="qwen-2.5-32b-local",
                    provider="swirl-vllm",
                    hosting="local",
                    region="eu-self-hosted",
                    licence="Apache-2.0",
                    eur_per_1m_input_tokens=0.0,
                    eur_per_1m_output_tokens=0.0,
                ),
                aigw.register_model(
                    model_id="mistral-large-eu",
                    provider="eu-api",
                    hosting="eu-external",
                    region="eu-west-fr",
                    licence="Commercial",
                    gpai_code_signatory=True,
                    eur_per_1m_input_tokens=2.0,
                    eur_per_1m_output_tokens=6.0,
                ),
            ]
        )

        # Confidential data routed to external API is strictly refused
        with self.assertRaises(aigw.AiGatewayPolicyError):
            gw.authorize_and_meter(
                project="hr-app", actor="alice", model_id="mistral-large-eu",
                data_class="confidential", use_case="doc-summary",
                prompt_tokens=1000, completion_tokens=500, monthly_budget_eur=50.0,
            )

        # Confidential data on local model succeeds with Art. 50 headers & zero prompt logging
        res = gw.authorize_and_meter(
            project="hr-app", actor="alice", model_id="qwen-2.5-32b-local",
            data_class="confidential", use_case="doc-summary",
            prompt_tokens=1000, completion_tokens=500, monthly_budget_eur=50.0,
        )
        self.assertEqual(res["response_headers"]["X-Swirl-AI-Generated"], "true")
        self.assertEqual(res["response_headers"]["X-Swirl-AI-Hosting"], "local")
        self.assertFalse(res["log_entry"]["prompt_content_logged"])

        # Annex III recruitment use case blocked without human oversight owner
        with self.assertRaises(aigw.AiGatewayPolicyError):
            gw.authorize_and_meter(
                project="hr-app", actor="alice", model_id="qwen-2.5-32b-local",
                data_class="confidential", use_case="recruitment",
                prompt_tokens=500, completion_tokens=200, monthly_budget_eur=50.0,
            )

        # Annex III allowed once oversight owner + risk assessment registered
        res_hr = gw.authorize_and_meter(
            project="hr-app", actor="alice", model_id="qwen-2.5-32b-local",
            data_class="confidential", use_case="recruitment",
            oversight_owner="dpo@example.eu", risk_assessment_ref="FRIA-2026-01",
            prompt_tokens=500, completion_tokens=200, monthly_budget_eur=50.0,
        )
        self.assertTrue(res_hr["allowed"])

        # Monthly budget cap enforced on paid EU external model
        with self.assertRaises(aigw.AiGatewayPolicyError):
            gw.authorize_and_meter(
                project="marketing", actor="bob", model_id="mistral-large-eu",
                data_class="public", use_case="copywriting",
                prompt_tokens=2_000_000, completion_tokens=1_000_000, monthly_budget_eur=5.0,
            )

        # Negative token counts and non-finite budgets/rates must be rejected (no spend crediting!)
        with self.assertRaises(aigw.AiGatewayConfigError):
            gw.authorize_and_meter(
                project="marketing", actor="bob", model_id="mistral-large-eu",
                data_class="public", use_case="copywriting",
                prompt_tokens=-500_000, completion_tokens=100, monthly_budget_eur=5.0,
            )
        with self.assertRaises(aigw.AiGatewayConfigError):
            gw.authorize_and_meter(
                project="marketing", actor="bob", model_id="mistral-large-eu",
                data_class="public", use_case="copywriting",
                prompt_tokens=100, completion_tokens=100, monthly_budget_eur=float("nan"),
            )
        with self.assertRaises(aigw.AiGatewayConfigError):
            aigw.register_model(
                model_id="bad-price", provider="p", hosting="local", region="eu", licence="MIT",
                eur_per_1m_input_tokens=-1.0,
            )
        # Tampered model dict with NaN/negative price cannot bypass SovereignAiGateway budget gate
        with self.assertRaises(aigw.AiGatewayConfigError):
            aigw.SovereignAiGateway([{"model_id": "m", "hosting": "local", "eur_per_1m_input_tokens": float("nan")}])
        with self.assertRaises(aigw.AiGatewayConfigError):
            aigw.register_model(
                model_id="bad-flag", provider="p", hosting="local", region="eu", licence="MIT",
                gpai_code_signatory="false",  # type: ignore[arg-type]
            )
        with self.assertRaises(aigw.AiGatewayConfigError):
            gw.authorize_and_meter(
                project="   ", actor="bob", model_id="mistral-large-eu",
                data_class="public", use_case="copywriting",
                prompt_tokens=10, completion_tokens=10, monthly_budget_eur=5.0,
            )


if __name__ == "__main__":
    unittest.main()
