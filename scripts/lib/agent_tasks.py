#!/usr/bin/env python3
"""Event-driven automation agent tasks with strict non-prod output guard (TODO §52).

Runs platform automation agents (incident first-analysis, dependency-update MR
proposals, failed-pipeline explanations) under a scoped project role and an AI
gateway EUR budget, producing strictly non-destructive outputs (`merge_request`,
`ticket_comment`, or `incident_note`) and NEVER permitting direct mutations to
production environments.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any

ALLOWED_TRIGGERS = ("alert", "failed_pipeline", "ticket")
ALLOWED_OUTPUT_MODES = ("merge_request", "ticket_comment", "incident_note")
PRIVILEGED_ROLES = frozenset({"platform-admin", "cluster-admin", "owner", "admin", "root", "superuser"})
FORBIDDEN_ACTIONS = frozenset(
    {
        "deploy_prod",
        "mutate_prod",
        "apply_manifest_prod",
        "delete_resource_prod",
        "grant_admin",
    }
)


@dataclass(frozen=True)
class AgentTaskSpec:
    task_id: str
    project: str
    trigger_type: str
    trigger_ref: str
    output_mode: str
    actor_token_name: str
    project_role: str = "developer"
    max_budget_eur: float = 0.50
    ai_model: str = "local/qwen2.5-coder-32b"
    data_classification: str = "confidential"

    def _validate_budget_and_routing(self) -> None:
        if (
            isinstance(self.max_budget_eur, bool)
            or not math.isfinite(float(self.max_budget_eur))
            or self.max_budget_eur <= 0
            or self.max_budget_eur > 5.0
        ):
            raise ValueError("max_budget_eur must be a finite number within (0, 5.0] EUR per task")
        if str(self.data_classification or "").strip().lower() in {"confidential", "restricted"} and not self.ai_model.startswith("local/"):
            raise ValueError(
                f"Confidential/restricted data ({self.data_classification}) must route strictly to a local/ model"
            )

    def validate(self) -> None:
        if not self.task_id or not self.project:
            raise ValueError("task_id and project are required")
        if self.trigger_type not in ALLOWED_TRIGGERS:
            raise ValueError(f"Unsupported trigger_type {self.trigger_type!r}; expected {ALLOWED_TRIGGERS}")
        if self.output_mode not in ALLOWED_OUTPUT_MODES:
            raise ValueError(
                f"Agent task output_mode {self.output_mode!r} refused; "
                f"agents may only emit {ALLOWED_OUTPUT_MODES} (never direct prod changes)"
            )
        if not self.actor_token_name.startswith("agent-"):
            raise ValueError("Agent task token name must carry the 'agent-' prefix for audit distinction")
        norm_role = str(self.project_role or "").strip().lower()
        if not norm_role or norm_role in PRIVILEGED_ROLES:
            raise ValueError(f"Agent task role {self.project_role!r} is overly privileged")
        self._validate_budget_and_routing()


def execute_agent_task(
    spec: AgentTaskSpec,
    *,
    proposed_actions: list[str],
    estimated_cost_eur: float,
    summary_markdown: str,
) -> dict[str, Any]:
    """Validate and record an automation agent task output with EU AI Act Art. 50 provenance."""
    spec.validate()
    if (
        isinstance(estimated_cost_eur, bool)
        or not math.isfinite(float(estimated_cost_eur))
        or estimated_cost_eur < 0
    ):
        raise ValueError(f"estimated_cost_eur must be a finite non-negative number, got {estimated_cost_eur!r}")
    if estimated_cost_eur > spec.max_budget_eur:
        raise ValueError(
            f"Estimated cost {estimated_cost_eur:.4f} EUR exceeds task budget {spec.max_budget_eur:.4f} EUR"
        )
    if not isinstance(proposed_actions, (list, tuple)):
        raise ValueError("proposed_actions must be a list of action strings")
    normalized_actions = {str(a or "").strip().lower() for a in proposed_actions}
    blocked = sorted(normalized_actions & FORBIDDEN_ACTIONS)
    if blocked:
        raise PermissionError(
            f"Agent task refused forbidden production/privilege action(s): {blocked}"
        )
    return {
        "taskId": spec.task_id,
        "project": spec.project,
        "trigger": {"type": spec.trigger_type, "ref": spec.trigger_ref},
        "outputMode": spec.output_mode,
        "actor": {"token": spec.actor_token_name, "type": "ai-agent", "role": spec.project_role},
        "aiGateway": {
            "model": spec.ai_model,
            "dataClassification": spec.data_classification,
            "costEur": round(estimated_cost_eur, 4),
            "budgetEur": spec.max_budget_eur,
            "promptLogged": False,
        },
        "aiActNotice": {
            "article": "EU AI Act Art. 50",
            "aiGenerated": True,
            "humanReviewRequired": True,
        },
        "proposedActions": list(proposed_actions),
        "summaryMarkdown": summary_markdown,
    }
