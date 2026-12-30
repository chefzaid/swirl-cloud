#!/usr/bin/env python3
"""Cost showback attribution by team and department (TODO §48).

Splits server and shared platform monthly costs across teams/departments using
application ownership (`swirl-cloud.io/team` labels or owner/job-profile maps),
preserving exact cent-level conservation: the sum of all team monthly totals
equals the total platform monthly cost (`nodes + shared`) with zero drift.
"""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
import re
import sys

_LIB_DIR = str(Path(__file__).resolve().parent)
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)
from cloud_validation import DNS_LABEL_RE as TEAM_LABEL_RE, md_cell as _cv_md_cell  # noqa: E402
CENT = Decimal("0.01")


class TeamCostError(ValueError):
    """Raised when cost showback inputs are invalid."""


def _dec(value) -> Decimal:
    if isinstance(value, bool):
        raise TeamCostError(f"Invalid boolean cost value: {value!r}")
    try:
        d = Decimal(str(value))
    except Exception as exc:
        raise TeamCostError(f"Invalid numeric cost value: {value!r}") from exc
    if not d.is_finite() or d < 0:
        raise TeamCostError(f"Cost or share must be finite and non-negative: {value!r}")
    return d


def _round_cents(d: Decimal) -> Decimal:
    return d.quantize(CENT, rounding=ROUND_HALF_UP)


def _distribute_exact_cents(total: Decimal, weights: dict[str, Decimal]) -> dict[str, Decimal]:
    """Allocate `total` (in exact cents) proportionally by `weights` using largest-remainder."""
    total_cents = int((_round_cents(total) * 100).to_integral_value(rounding=ROUND_HALF_UP))
    keys = sorted(weights.keys())
    if not keys:
        return {}
    weight_sum = sum(weights.values(), Decimal(0))
    if weight_sum <= 0:
        # Equal split if all weights are zero
        weights = {k: Decimal(1) for k in keys}
        weight_sum = Decimal(len(keys))

    raw_shares = []
    floor_sum = 0
    for k in keys:
        exact = Decimal(total_cents) * weights[k] / weight_sum
        floored = int(exact)
        rem = exact - floored
        raw_shares.append((k, floored, rem))
        floor_sum += floored

    missing = total_cents - floor_sum
    # Award leftover pennies to the largest fractional remainders (tie-break deterministically by key)
    order = sorted(range(len(raw_shares)), key=lambda i: (-raw_shares[i][2], raw_shares[i][0]))
    cents_by_key = {k: floored for k, floored, _ in raw_shares}
    for idx in order[:missing]:
        k = raw_shares[idx][0]
        cents_by_key[k] += 1

    return {k: (Decimal(cents_by_key[k]) / Decimal(100)).quantize(CENT) for k in keys}


def resolve_team(
    workload: dict,
    *,
    app_owners: dict[str, str] | None = None,
    owner_to_team: dict[str, str] | None = None,
    namespace_teams: dict[str, str] | None = None,
    default_team: str = "platform",
) -> str:
    """Resolve owning team with precedence: workload label > namespace label > app owner -> job profile > default."""
    team = str(workload.get("team") or "").strip().lower()
    if not team and namespace_teams:
        team = str(namespace_teams.get(str(workload.get("namespace") or ""), "")).strip().lower()
    if not team and app_owners:
        app = str(workload.get("workload") or workload.get("application") or "").strip()
        owner = str(app_owners.get(app) or "").strip()
        if owner and owner_to_team:
            team = str(owner_to_team.get(owner) or "").strip().lower()
        elif owner:
            team = owner.lower()
    if not team:
        team = default_team
    if not TEAM_LABEL_RE.fullmatch(team):
        raise TeamCostError(f"Invalid team identifier {team!r}: expected lowercase DNS label")
    return team


def _aggregate_team_direct_costs(
    workloads: list[dict],
    *,
    app_owners: dict[str, str] | None,
    owner_to_team: dict[str, str] | None,
    namespace_teams: dict[str, str] | None,
) -> tuple[dict[str, Decimal], dict[str, dict[str, Decimal]], dict[str, dict[str, Decimal]]]:
    direct_by_team: dict[str, Decimal] = {}
    by_team_env: dict[str, dict[str, Decimal]] = {}
    by_team_app: dict[str, dict[str, Decimal]] = {}
    for w in workloads:
        direct = _dec(w.get("direct_monthly_cost", 0))
        team = resolve_team(w, app_owners=app_owners, owner_to_team=owner_to_team, namespace_teams=namespace_teams)
        env = str(w.get("environment") or "platform").strip()
        app = str(w.get("workload") or w.get("application") or "unknown").strip()
        direct_by_team[team] = direct_by_team.get(team, Decimal(0)) + direct
        by_team_env.setdefault(team, {})[env] = by_team_env.get(team, {}).get(env, Decimal(0)) + direct
        by_team_app.setdefault(team, {})[app] = by_team_app.get(team, {}).get(app, Decimal(0)) + direct
    return direct_by_team, by_team_env, by_team_app


def _build_team_entries(
    allocated_totals: dict[str, Decimal],
    direct_by_team: dict[str, Decimal],
    by_team_env: dict[str, dict[str, Decimal]],
    by_team_app: dict[str, dict[str, Decimal]],
    *,
    platform_total: Decimal,
    team_departments: dict[str, str] | None,
    currency: str,
) -> list[dict]:
    teams_out = []
    for team in sorted(allocated_totals.keys()):
        direct_val = _round_cents(direct_by_team.get(team, Decimal(0)))
        total_val = allocated_totals[team]
        overhead_val = _round_cents(total_val - direct_val)
        share_pct = float((total_val / platform_total * Decimal(100)).quantize(CENT)) if platform_total > 0 else 0.0
        teams_out.append({
            "team": team,
            "department": (team_departments or {}).get(team, team),
            "currency": currency,
            "direct_monthly_cost": float(direct_val),
            "allocated_overhead_cost": float(overhead_val),
            "total_monthly_cost": float(total_val),
            "share_percent": share_pct,
            "by_environment": {k: float(_round_cents(v)) for k, v in sorted(by_team_env.get(team, {}).items())},
            "by_application": {k: float(_round_cents(v)) for k, v in sorted(by_team_app.get(team, {}).items())},
        })
    return teams_out


def compute_team_showback(
    *,
    node_monthly_costs: dict[str, float | str | Decimal],
    shared_monthly_costs: dict[str, float | str | Decimal] | None = None,
    workloads: list[dict],
    app_owners: dict[str, str] | None = None,
    owner_to_team: dict[str, str] | None = None,
    namespace_teams: dict[str, str] | None = None,
    team_departments: dict[str, str] | None = None,
    currency: str = "EUR",
    overhead_mode: str = "proportional",
) -> dict:
    """Compute monthly cost attribution by team, environment, and application.

    overhead_mode:
      - 'proportional': distributes idle node capacity + shared costs in exact
        proportion to each team's direct workload cost so every euro of the
        platform total is attributed across active teams.
      - 'platform': keeps idle + shared costs under the 'platform' team while
        still summing to the exact platform total.
    """
    if overhead_mode not in ("proportional", "platform"):
        raise TeamCostError(f"Unsupported overhead_mode {overhead_mode!r}; expected 'proportional' or 'platform'")

    node_total = sum((_dec(v) for v in node_monthly_costs.values()), Decimal(0))
    shared_total = sum((_dec(v) for v in (shared_monthly_costs or {}).values()), Decimal(0))
    platform_total = _round_cents(node_total + shared_total)

    direct_by_team, by_team_env, by_team_app = _aggregate_team_direct_costs(
        workloads, app_owners=app_owners, owner_to_team=owner_to_team, namespace_teams=namespace_teams,
    )
    direct_sum = sum(direct_by_team.values(), Decimal(0))
    if direct_sum > node_total:
        scale = (node_total / direct_sum) if node_total > 0 else Decimal(0)
        direct_by_team = {t: v * scale for t, v in direct_by_team.items()}
        direct_sum = node_total

    idle_total = max(Decimal(0), node_total - direct_sum)
    overhead_total = max(Decimal(0), platform_total - _round_cents(direct_sum))

    if not direct_by_team:
        direct_by_team = {"platform": Decimal(0)}
        by_team_env.setdefault("platform", {})
        by_team_app.setdefault("platform", {})

    if overhead_mode == "proportional":
        allocated_totals = _distribute_exact_cents(platform_total, direct_by_team)
    else:
        direct_cents = _distribute_exact_cents(_round_cents(direct_sum), direct_by_team) if direct_sum > 0 else {
            k: Decimal("0.00") for k in direct_by_team
        }
        allocated_totals = dict(direct_cents)
        allocated_totals["platform"] = _round_cents(allocated_totals.get("platform", Decimal("0.00")) + overhead_total)
        by_team_env.setdefault("platform", {})
        by_team_app.setdefault("platform", {})

    teams_out = _build_team_entries(
        allocated_totals, direct_by_team, by_team_env, by_team_app,
        platform_total=platform_total, team_departments=team_departments, currency=currency,
    )
    sum_of_teams = _round_cents(sum((_dec(t["total_monthly_cost"]) for t in teams_out), Decimal(0)))
    return {
        "currency": currency,
        "overhead_mode": overhead_mode,
        "node_monthly_cost": float(_round_cents(node_total)),
        "shared_monthly_cost": float(_round_cents(shared_total)),
        "idle_monthly_cost": float(_round_cents(idle_total)),
        "platform_total_monthly_cost": float(platform_total),
        "teams_total_monthly_cost": float(sum_of_teams),
        "reconciles_exact_total": sum_of_teams == platform_total,
        "teams": teams_out,
    }


def _prom_escape(val: object) -> str:
    return str(val).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "")


def _md_cell(val: object) -> str:
    return _cv_md_cell(val, escape_backslashes=False)


def render_prometheus_metrics(report: dict) -> str:
    """Render Prometheus exposition lines for team monthly costs."""
    lines = [
        "# HELP swirl_cloud_cost_team_monthly Monthly platform cost allocated to each team.",
        "# TYPE swirl_cloud_cost_team_monthly gauge",
    ]
    cur = _prom_escape(report["currency"])
    for t in report["teams"]:
        lines.append(
            f'swirl_cloud_cost_team_monthly{{team="{_prom_escape(t["team"])}",'
            f'department="{_prom_escape(t["department"])}",currency="{cur}"}} '
            f'{t["total_monthly_cost"]:.2f}'
        )
    return "\n".join(lines) + "\n"


def render_markdown_section(report: dict) -> str:
    """Render a concise Platform Report Markdown table of monthly cost by team."""
    cur = _md_cell(report["currency"])
    lines = [
        "## Monthly Cost by Team",
        "",
        "| Team | Department | Direct | Overhead | Total | Share |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ]
    for t in report["teams"]:
        lines.append(
            f"| {_md_cell(t['team'])} | {_md_cell(t['department'])} | {t['direct_monthly_cost']:.2f} {cur} | "
            f"{t['allocated_overhead_cost']:.2f} {cur} | **{t['total_monthly_cost']:.2f} {cur}** | "
            f"{t['share_percent']:.2f}% |"
        )
    lines.append(
        f"| **Platform total** | — | — | — | **{report['platform_total_monthly_cost']:.2f} {cur}** | **100.00%** |"
    )
    return "\n".join(lines) + "\n"
