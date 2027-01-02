#!/usr/bin/env python3
"""Elastic EU burst worker planner & cost-showback tracker (TODO §52).

Fixed-cost bare-metal servers remain the default. When Capacity Planning shows
no headroom for CI jobs or preview environments, this module plans ephemeral
hourly-billed workers at an approved EU provider (Hetzner or OVHcloud, reusing
`opentofu/modules/`) within strict worker-count and monthly budget caps,
drains and removes idle burst workers automatically, and attributes exact burst
costs to Cost Showback.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any

APPROVED_EU_PROVIDERS: dict[str, dict[str, Any]] = {
    "hetzner": {
        "regions": ("fsn1", "nbg1", "hel1"),
        "module": "opentofu/modules/hetzner",
        "default_hourly_eur": 0.045,  # e.g. CPX41/CCX23 class EU worker
    },
    "ovhcloud": {
        "regions": ("GRA11", "SBG5", "RBX", "DE1", "WAW1"),
        "module": "opentofu/modules/ovhcloud",
        "default_hourly_eur": 0.055,
    },
}


@dataclass(frozen=True)
class ElasticPolicy:
    provider: str = "hetzner"
    region: str = "fsn1"
    max_burst_workers: int = 3
    max_monthly_burst_budget_eur: float = 120.0
    hourly_rate_eur: float = 0.045
    scale_out_cpu_threshold: float = 0.85
    scale_out_memory_threshold: float = 0.85
    scale_out_ci_queue_depth: int = 3
    idle_drain_minutes: int = 20

    def _validate_limits_and_thresholds(self) -> None:
        if (
            isinstance(self.max_monthly_burst_budget_eur, bool)
            or not math.isfinite(float(self.max_monthly_burst_budget_eur))
            or float(self.max_monthly_burst_budget_eur) < 0
        ):
            raise ValueError("max_monthly_burst_budget_eur must be a finite number >= 0")
        if (
            isinstance(self.hourly_rate_eur, bool)
            or not math.isfinite(float(self.hourly_rate_eur))
            or float(self.hourly_rate_eur) <= 0
        ):
            raise ValueError("hourly_rate_eur must be a finite number > 0")
        if isinstance(self.idle_drain_minutes, bool) or self.idle_drain_minutes < 5:
            raise ValueError("idle_drain_minutes must be >= 5 to prevent thrashing")
        for label, val in (
            ("scale_out_cpu_threshold", self.scale_out_cpu_threshold),
            ("scale_out_memory_threshold", self.scale_out_memory_threshold),
        ):
            if isinstance(val, bool) or not math.isfinite(float(val)) or not (0.0 < float(val) <= 1.0):
                raise ValueError(f"{label} must be a finite number in (0, 1]")

    def validate(self) -> None:
        spec = APPROVED_EU_PROVIDERS.get(self.provider)
        if spec is None:
            raise ValueError(
                f"Provider {self.provider!r} is not an approved EU provider "
                f"({sorted(APPROVED_EU_PROVIDERS)})"
            )
        if self.region not in spec["regions"]:
            raise ValueError(
                f"Region {self.region!r} is not an approved EU region for "
                f"{self.provider} ({spec['regions']})"
            )
        if isinstance(self.max_burst_workers, bool) or self.max_burst_workers < 0 or self.max_burst_workers > 20:
            raise ValueError(f"max_burst_workers out of bounds (0..20): {self.max_burst_workers}")
        self._validate_limits_and_thresholds()


def _validate_elastic_inputs(
    cluster_cpu_utilization: float,
    cluster_memory_utilization: float,
    month_to_date_burst_eur: float,
    ci_queue_depth: int,
    pending_preview_pods: int,
    burst_nodes: list[dict[str, Any]],
) -> None:
    for label, val in (
        ("cluster_cpu_utilization", cluster_cpu_utilization),
        ("cluster_memory_utilization", cluster_memory_utilization),
        ("month_to_date_burst_eur", month_to_date_burst_eur),
    ):
        if isinstance(val, bool) or not math.isfinite(float(val)) or float(val) < 0:
            raise ValueError(f"{label} must be a finite non-negative number")
    for label, val in (
        ("ci_queue_depth", ci_queue_depth),
        ("pending_preview_pods", pending_preview_pods),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError(f"{label} must be a non-negative integer")
    for node in burst_nodes:
        rh = node.get("running_hours", 0.0)
        if isinstance(rh, bool) or not math.isfinite(float(rh)) or float(rh) < 0:
            raise ValueError(f"Burst node {node.get('name')!r} running_hours must be a finite non-negative number")


def _select_scale_out_actions(
    policy: ElasticPolicy,
    pressure_reasons: list[str],
    active_burst_count: int,
    budget_remaining: float,
    ci_queue_depth: int,
    pending_preview_pods: int,
) -> tuple[list[dict[str, Any]], str | None]:
    if active_burst_count >= policy.max_burst_workers:
        return [], "max_burst_workers_reached"
    if budget_remaining < policy.hourly_rate_eur:
        return [], "monthly_burst_budget_exhausted"
    desired_add = 2 if (ci_queue_depth >= policy.scale_out_ci_queue_depth * 2 or pending_preview_pods >= 3) else 1
    allowed_add = min(
        desired_add,
        policy.max_burst_workers - active_burst_count,
        int(budget_remaining // policy.hourly_rate_eur),
    )
    return [
        {
            "action": "provision-eu-worker",
            "provider": policy.provider,
            "region": policy.region,
            "tofuModule": APPROVED_EU_PROVIDERS[policy.provider]["module"],
            "taint": "swirl-cloud.io/workload=burst:NoSchedule",
            "hourlyRateEur": policy.hourly_rate_eur,
            "workerIndex": active_burst_count + idx + 1,
            "reasons": list(pressure_reasons),
        }
        for idx in range(allowed_add)
    ], None


def _collect_idle_drain_actions(
    policy: ElasticPolicy, burst_nodes: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], set[str]]:
    actions: list[dict[str, Any]] = []
    drained_names: set[str] = set()
    for node in burst_nodes:
        if int(node.get("active_workloads", 0)) == 0 and int(node.get("idle_minutes", 0)) >= policy.idle_drain_minutes:
            actions.append({
                "action": "drain-and-destroy",
                "node": node["name"],
                "provider": policy.provider,
                "region": policy.region,
                "reason": f"idle for {node['idle_minutes']}m >= {policy.idle_drain_minutes}m",
            })
            drained_names.add(node["name"])
    return actions, drained_names


def _collect_pressure_reasons(
    policy: ElasticPolicy,
    cluster_cpu_utilization: float,
    cluster_memory_utilization: float,
    ci_queue_depth: int,
    pending_preview_pods: int,
) -> list[str]:
    reasons: list[str] = []
    if cluster_cpu_utilization >= policy.scale_out_cpu_threshold:
        reasons.append(f"cpu={cluster_cpu_utilization:.2f}>={policy.scale_out_cpu_threshold:.2f}")
    if cluster_memory_utilization >= policy.scale_out_memory_threshold:
        reasons.append(f"mem={cluster_memory_utilization:.2f}>={policy.scale_out_memory_threshold:.2f}")
    if ci_queue_depth >= policy.scale_out_ci_queue_depth:
        reasons.append(f"ci_queue={ci_queue_depth}>={policy.scale_out_ci_queue_depth}")
    if pending_preview_pods > 0:
        reasons.append(f"pending_previews={pending_preview_pods}")
    return reasons


def plan_elastic_workers(
    *,
    policy: ElasticPolicy,
    cluster_cpu_utilization: float,
    cluster_memory_utilization: float,
    ci_queue_depth: int,
    pending_preview_pods: int,
    nodes: list[dict[str, Any]],
    month_to_date_burst_eur: float = 0.0,
) -> dict[str, Any]:
    """Compute scale-out / scale-in actions without ever touching fixed nodes."""
    policy.validate()
    burst_nodes = [n for n in nodes if n.get("role") == "burst"]
    fixed_nodes = [n for n in nodes if n.get("role") != "burst"]
    _validate_elastic_inputs(
        cluster_cpu_utilization, cluster_memory_utilization, month_to_date_burst_eur,
        ci_queue_depth, pending_preview_pods, burst_nodes,
    )

    active_session_cost = round(
        sum(float(n.get("running_hours", 0.0)) * policy.hourly_rate_eur for n in burst_nodes),
        4,
    )
    total_month_burst_cost = round(month_to_date_burst_eur + active_session_cost, 4)
    budget_remaining = round(policy.max_monthly_burst_budget_eur - total_month_burst_cost, 4)

    actions, drained_names = _collect_idle_drain_actions(policy, burst_nodes)
    pressure_reasons = _collect_pressure_reasons(
        policy, cluster_cpu_utilization, cluster_memory_utilization, ci_queue_depth, pending_preview_pods
    )
    active_burst_count = len(burst_nodes) - len(drained_names)
    scale_blocked_reason: str | None = None
    if pressure_reasons and not drained_names:
        add_actions, scale_blocked_reason = _select_scale_out_actions(
            policy, pressure_reasons, active_burst_count, budget_remaining, ci_queue_depth, pending_preview_pods,
        )
        actions.extend(add_actions)

    return {
        "provider": policy.provider,
        "region": policy.region,
        "fixedNodes": len(fixed_nodes),
        "activeBurstNodes": active_burst_count,
        "pressureReasons": pressure_reasons,
        "scaleBlockedReason": scale_blocked_reason,
        "actions": actions,
        "costShowback": {
            "currency": "EUR",
            "activeBurstSessionEur": active_session_cost,
            "monthToDateBurstEur": total_month_burst_cost,
            "monthlyBudgetCapEur": policy.max_monthly_burst_budget_eur,
            "budgetRemainingEur": max(0.0, budget_remaining),
        },
    }
