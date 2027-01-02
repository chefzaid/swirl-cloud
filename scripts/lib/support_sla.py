#!/usr/bin/env python3
"""Support SLA plan catalogue validator & monthly ticket response-time evaluator (TODO §66, §38)."""

from __future__ import annotations

import math
import pathlib

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_PLANS_PATH = ROOT / "config/support-plans.yaml"
SEVERITIES = ("P1", "P2", "P3", "P4")


class SupportSlaError(ValueError):
    """Raised when support plan definitions or ticket evaluation inputs are invalid."""


def _finite_nonneg(value: object, label: str) -> float:
    if isinstance(value, bool):
        raise SupportSlaError(f"{label} must be a finite non-negative number, not boolean")
    try:
        num = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        raise SupportSlaError(f"{label} must be a finite non-negative number, got {value!r}") from None
    if not math.isfinite(num) or num < 0.0:
        raise SupportSlaError(f"{label} must be a finite non-negative number, got {value!r}")
    return num


def _validate_paid_response_targets(pid: str, rt: dict) -> None:
    vals = [rt[s] for s in SEVERITIES]
    if any(v is None for v in vals):
        raise SupportSlaError(f"Paid plan {pid!r} must define concrete targets for P1-P4")
    if not (vals[0] <= vals[1] <= vals[2] <= vals[3]):
        raise SupportSlaError(f"Plan {pid!r} response targets must be non-decreasing P1<=P2<=P3<=P4")


def _validate_response_times(pid: str, rt: object, monthly_eur: float) -> None:
    if not isinstance(rt, dict):
        raise SupportSlaError(f"Plan {pid!r} responseTimeMinutes must be a mapping")
    for sev in SEVERITIES:
        if sev not in rt:
            raise SupportSlaError(f"Plan {pid!r} missing responseTimeMinutes.{sev}")
        val = rt[sev]
        if val is not None and (isinstance(val, bool) or not isinstance(val, int) or val <= 0):
            raise SupportSlaError(f"Plan {pid!r} responseTimeMinutes.{sev} must be a positive integer or null")
    # Paid plans must define monotonic SLA response targets (P1 <= P2 <= P3 <= P4)
    if monthly_eur > 0:
        _validate_paid_response_targets(pid, rt)


def _validate_support_plan_entry(plan: object, seen_ids: dict[str, dict]) -> tuple[str, dict]:
    if not isinstance(plan, dict):
        raise SupportSlaError("Each support plan entry must be a mapping")
    pid = str(plan.get("id", "")).strip()
    if not pid or pid in seen_ids:
        raise SupportSlaError(f"Missing or duplicate support plan id {pid!r}")
    monthly_eur = _finite_nonneg(plan.get("monthlyEurPerInstallation", -1), f"Plan {pid!r} monthlyEurPerInstallation")
    _validate_response_times(pid, plan.get("responseTimeMinutes"), monthly_eur)
    return pid, plan


def load_and_validate_support_plans(path: pathlib.Path | None = None) -> dict[str, dict]:
    p = pathlib.Path(path) if path is not None else DEFAULT_PLANS_PATH
    if p.is_symlink():
        raise SupportSlaError(f"Refusing to read symlinked support-plans file: {p}")
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise SupportSlaError(f"Failed to load support-plans file {p}: {exc}") from None
    if not isinstance(data, dict) or data.get("schemaVersion") != 1:
        raise SupportSlaError(f"Invalid support-plans schema in {p}")
    plans = data.get("plans") or []
    if not isinstance(plans, list) or not plans:
        raise SupportSlaError("support-plans.yaml must define at least one plan")

    out: dict[str, dict] = {}
    for plan in plans:
        pid, validated_plan = _validate_support_plan_entry(plan, out)
        out[pid] = validated_plan
    return out


def _parse_sla_ticket(tk: object) -> tuple[str, str, float]:
    if not isinstance(tk, dict):
        raise SupportSlaError("Each ticket must be a mapping")
    tid = str(tk.get("id") or "").strip()
    if not tid:
        raise SupportSlaError("Each ticket must include a non-empty 'id'")
    sev = str(tk.get("severity") or "").upper()
    if sev not in SEVERITIES:
        raise SupportSlaError(f"Unknown ticket severity {sev!r}")
    if "first_response_minutes" not in tk:
        raise SupportSlaError(f"Ticket {tid!r} missing 'first_response_minutes'")
    elapsed = _finite_nonneg(tk["first_response_minutes"], f"ticket {tid!r} first_response_minutes")
    return tid, sev, elapsed


def evaluate_monthly_ticket_sla(plan_id: str, tickets: list[dict], *, path: pathlib.Path | None = None) -> dict:
    """Evaluate a month of Zammad tickets against the contracted support plan's response SLAs."""
    plans = load_and_validate_support_plans(path)
    if plan_id not in plans:
        raise SupportSlaError(f"Unknown support plan {plan_id!r}")
    plan = plans[plan_id]
    targets = plan["responseTimeMinutes"]

    breaches: list[dict] = []
    by_sev: dict[str, dict] = {s: {"total": 0, "met": 0, "breached": 0} for s in SEVERITIES}

    if not isinstance(tickets, list):
        raise SupportSlaError("tickets must be a list of ticket mappings")
    for tk in tickets:
        tid, sev, elapsed = _parse_sla_ticket(tk)
        by_sev[sev]["total"] += 1
        target = targets[sev]
        if target is None or elapsed <= float(target):
            by_sev[sev]["met"] += 1
        else:
            by_sev[sev]["breached"] += 1
            breaches.append({
                "ticket_id": tid,
                "severity": sev,
                "first_response_minutes": elapsed,
                "target_minutes": target,
            })

    total = len(tickets)
    met = total - len(breaches)
    return {
        "plan_id": plan_id,
        "monthly_eur": plan["monthlyEurPerInstallation"],
        "total_tickets": total,
        "met_tickets": met,
        "breached_tickets": len(breaches),
        "sla_compliance_pct": round((met / total) * 100.0, 2) if total else 100.0,
        "all_severities_met": len(breaches) == 0,
        "by_severity": by_sev,
        "breaches": breaches,
    }
