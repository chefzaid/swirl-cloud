#!/usr/bin/env python3
"""Sovereign OpenAI-compatible AI Gateway policy & EU AI Act Art. 50/Annex III engine (TODO §41).

Routes project inference requests strictly by data classification (`confidential`/
`restricted` pinned to in-cluster local models only), enforces per-project monthly
EUR budgets, logs zero prompt contents by default, attaches EU AI Act Art. 50
machine-readable transparency headers, and blocks Annex III high-risk AI use cases
without a registered human oversight owner.
"""

from __future__ import annotations

from datetime import datetime, timezone
import math

DATA_CLASSES = frozenset({"public", "internal", "confidential", "restricted"})
LOCAL_ONLY_CLASSES = frozenset({"confidential", "restricted"})
HIGH_RISK_ANNEX_III_USES = frozenset(
    {
        "recruitment",
        "worker_evaluation",
        "credit_scoring",
        "biometric_categorization",
        "critical_infrastructure_safety",
    }
)


class AiGatewayPolicyError(PermissionError):
    pass


class AiGatewayConfigError(ValueError):
    pass


def _non_negative_float(raw, label: str) -> float:
    if isinstance(raw, bool):
        raise AiGatewayConfigError(f"{label} must be a non-negative finite number")
    try:
        val = float(raw)
    except (TypeError, ValueError):
        raise AiGatewayConfigError(f"{label} must be a non-negative finite number") from None
    if not math.isfinite(val) or val < 0.0:
        raise AiGatewayConfigError(f"{label} must be a non-negative finite number, got {raw!r}")
    return val


def _non_negative_int(raw, label: str) -> int:
    if isinstance(raw, bool):
        raise AiGatewayConfigError(f"{label} must be a non-negative integer")
    try:
        val = int(raw)
    except (TypeError, ValueError):
        raise AiGatewayConfigError(f"{label} must be a non-negative integer") from None
    if val < 0:
        raise AiGatewayConfigError(f"{label} must be a non-negative integer, got {raw!r}")
    return val


def register_model(
    *,
    model_id: str,
    provider: str,
    hosting: str,
    region: str,
    licence: str,
    gpai_code_signatory: bool = False,
    eur_per_1m_input_tokens: float = 0.0,
    eur_per_1m_output_tokens: float = 0.0,
) -> dict:
    """Register a model in the gateway registry with provenance and hosting jurisdiction."""
    if hosting not in ("local", "eu-external", "non-eu-external"):
        raise AiGatewayConfigError(f"Invalid hosting {hosting!r}")
    if (
        not isinstance(model_id, str) or not model_id.strip()
        or not isinstance(provider, str) or not provider.strip()
        or not isinstance(region, str) or not region.strip()
        or not isinstance(licence, str) or not licence.strip()
    ):
        raise AiGatewayConfigError("model_id, provider, region, and licence are required")
    if not isinstance(gpai_code_signatory, bool):
        raise AiGatewayConfigError("gpai_code_signatory must be a boolean")
    in_price = _non_negative_float(eur_per_1m_input_tokens, "eur_per_1m_input_tokens")
    out_price = _non_negative_float(eur_per_1m_output_tokens, "eur_per_1m_output_tokens")
    return {
        "model_id": model_id,
        "provider": provider,
        "hosting": hosting,
        "region": region,
        "licence": licence,
        "gpai_code_signatory": gpai_code_signatory,
        "eur_per_1m_input_tokens": in_price,
        "eur_per_1m_output_tokens": out_price,
    }


def validate_use_case(
    *,
    use_case: str,
    oversight_owner: str | None = None,
    risk_assessment_ref: str | None = None,
) -> dict:
    """Enforce EU AI Act Annex III human-oversight registration for high-risk uses."""
    uc = str(use_case or "").strip().lower()
    if not uc:
        raise AiGatewayConfigError("Declared AI use_case is required")
    high_risk = uc in HIGH_RISK_ANNEX_III_USES
    if high_risk:
        if not oversight_owner or not str(oversight_owner).strip():
            raise AiGatewayPolicyError(
                f"EU AI Act Annex III high-risk use case {uc!r} is blocked until a human oversight_owner is named"
            )
        if not risk_assessment_ref or not str(risk_assessment_ref).strip():
            raise AiGatewayPolicyError(
                f"EU AI Act Annex III high-risk use case {uc!r} requires a risk_assessment_ref"
            )
    return {
        "use_case": uc,
        "annex_iii_high_risk": high_risk,
        "oversight_owner": str(oversight_owner).strip() if oversight_owner else None,
        "risk_assessment_ref": str(risk_assessment_ref).strip() if risk_assessment_ref else None,
    }


class SovereignAiGateway:
    """Policy engine and metadata-only auditor for Swirl Cloud's AI Gateway."""

    def __init__(self, models: list[dict]):
        self.models: dict[str, dict] = {}
        for m in models:
            if not isinstance(m, dict) or not str(m.get("model_id") or "").strip():
                raise AiGatewayConfigError("Each model must be a dict with a non-empty model_id")
            if m.get("hosting") not in ("local", "eu-external", "non-eu-external"):
                raise AiGatewayConfigError(f"Invalid hosting {m.get('hosting')!r}")
            entry = dict(m)
            entry["eur_per_1m_input_tokens"] = _non_negative_float(
                m.get("eur_per_1m_input_tokens", 0.0), "eur_per_1m_input_tokens"
            )
            entry["eur_per_1m_output_tokens"] = _non_negative_float(
                m.get("eur_per_1m_output_tokens", 0.0), "eur_per_1m_output_tokens"
            )
            self.models[entry["model_id"]] = entry
        self.project_spend_eur: dict[str, float] = {}
        self.metadata_logs: list[dict] = []

    @staticmethod
    def _check_sovereignty_routing(model_id: str, model: dict, data_class: str, allow_non_eu_public: bool) -> None:
        if data_class in LOCAL_ONLY_CLASSES and model["hosting"] != "local":
            raise AiGatewayPolicyError(
                f"Data class {data_class!r} may ONLY be processed by local in-cluster models "
                f"(refused {model_id!r} with hosting={model['hosting']!r})"
            )
        if model["hosting"] == "non-eu-external" and not (data_class == "public" and allow_non_eu_public):
            raise AiGatewayPolicyError(
                f"Non-EU external model {model_id!r} is refused for data_class={data_class!r}"
            )

    @staticmethod
    def _build_art50_headers(model_id: str, model: dict) -> dict[str, str]:
        return {
            "X-Swirl-AI-Generated": "true",
            "X-Swirl-AI-Model": model_id,
            "X-Swirl-AI-Hosting": model["hosting"],
            "X-Swirl-AI-Region": model["region"],
            "X-Swirl-AI-Act-Notice": "EU-AI-Act-Art-50-Machine-Readable-Mark",
        }

    def _charge_project_budget(self, project: str, model: dict, prompt_tokens: int, completion_tokens: int, monthly_budget_eur: float) -> float:
        p_tok = _non_negative_int(prompt_tokens, "prompt_tokens")
        c_tok = _non_negative_int(completion_tokens, "completion_tokens")
        budget = _non_negative_float(monthly_budget_eur, "monthly_budget_eur")
        cost_eur = round(
            (p_tok / 1_000_000.0) * model["eur_per_1m_input_tokens"]
            + (c_tok / 1_000_000.0) * model["eur_per_1m_output_tokens"],
            6,
        )
        spent = self.project_spend_eur.get(project, 0.0)
        if round(spent + cost_eur, 6) > budget:
            raise AiGatewayPolicyError(
                f"Project {project!r} AI monthly budget exceeded ({spent + cost_eur:.4f} EUR > {budget:.2f} EUR)"
            )
        self.project_spend_eur[project] = round(spent + cost_eur, 6)
        return cost_eur

    def authorize_and_meter(
        self,
        *,
        project: str,
        actor: str,
        model_id: str,
        data_class: str,
        use_case: str,
        prompt_tokens: int,
        completion_tokens: int,
        monthly_budget_eur: float,
        oversight_owner: str | None = None,
        risk_assessment_ref: str | None = None,
        allow_non_eu_public: bool = False,
        now: datetime | None = None,
    ) -> dict:
        if not isinstance(project, str) or not project.strip() or not isinstance(actor, str) or not actor.strip():
            raise AiGatewayConfigError("project and actor must be non-empty strings")
        if not isinstance(allow_non_eu_public, bool):
            raise AiGatewayConfigError("allow_non_eu_public must be a boolean")
        if data_class not in DATA_CLASSES:
            raise AiGatewayConfigError(f"Unknown data_class {data_class!r}")
        model = self.models.get(model_id)
        if model is None:
            raise AiGatewayPolicyError(f"Model {model_id!r} is not on the gateway allowlist")

        uc_info = validate_use_case(
            use_case=use_case, oversight_owner=oversight_owner, risk_assessment_ref=risk_assessment_ref,
        )
        self._check_sovereignty_routing(model_id, model, data_class, allow_non_eu_public)
        cost_eur = self._charge_project_budget(project, model, prompt_tokens, completion_tokens, monthly_budget_eur)

        ts = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        # Metadata-only log: zero prompt/completion content stored by default
        log_entry = {
            "timestamp": ts, "project": project, "actor": actor, "model_id": model_id,
            "hosting": model["hosting"], "data_class": data_class, "use_case": uc_info["use_case"],
            "prompt_tokens": int(prompt_tokens), "completion_tokens": int(completion_tokens),
            "cost_eur": cost_eur, "prompt_content_logged": False,
        }
        self.metadata_logs.append(log_entry)
        return {
            "allowed": True, "cost_eur": cost_eur, "project_spent_eur": self.project_spend_eur[project],
            "response_headers": self._build_art50_headers(model_id, model), "log_entry": log_entry,
        }
