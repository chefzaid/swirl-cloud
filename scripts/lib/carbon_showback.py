#!/usr/bin/env python3
"""Energy (kWh/month) and GHG Scope 2 Carbon (kgCO2e/month) showback allocator (TODO §34 / ADR 0061).

Allocates measured bare-metal server power (Watts from RAPL/BMC via Kepler or
Scaphandre) across namespaces and workloads using the exact same 65% CPU / 35%
memory share as Cost Showback, then converts kWh into kgCO2e using a dated,
sourced European grid carbon intensity factor so customers can include auditable
Scope 2 figures in CSRD sustainability reports.
"""

from __future__ import annotations

import math
from pathlib import Path
import sys

_LIB_DIR = str(Path(__file__).resolve().parent)
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)
from cloud_validation import md_cell as _cv_md_cell  # noqa: E402

HOURS_PER_MONTH = 730.0
CPU_WEIGHT = 0.65
MEM_WEIGHT = 0.35

# Official European Environment Agency (EEA) / national TSO annual electricity
# generation greenhouse gas emission intensity factors (gCO2e/kWh).
GRID_INTENSITY_GCO2_PER_KWH = {
    "FR": {"gco2_per_kwh": 32.0, "source": "EEA / RTE Eco2mix", "intensity_date": "2025-12-31"},
    "SE": {"gco2_per_kwh": 14.0, "source": "EEA Electricity Emission Intensity", "intensity_date": "2025-12-31"},
    "FI": {"gco2_per_kwh": 47.0, "source": "EEA Electricity Emission Intensity", "intensity_date": "2025-12-31"},
    "AT": {"gco2_per_kwh": 95.0, "source": "EEA Electricity Emission Intensity", "intensity_date": "2025-12-31"},
    "BE": {"gco2_per_kwh": 124.0, "source": "EEA Electricity Emission Intensity", "intensity_date": "2025-12-31"},
    "ES": {"gco2_per_kwh": 141.0, "source": "EEA Electricity Emission Intensity", "intensity_date": "2025-12-31"},
    "EU27": {"gco2_per_kwh": 213.0, "source": "EEA EU-27 Average Emission Intensity", "intensity_date": "2025-12-31"},
    "NL": {"gco2_per_kwh": 253.0, "source": "EEA Electricity Emission Intensity", "intensity_date": "2025-12-31"},
    "IE": {"gco2_per_kwh": 272.0, "source": "EEA Electricity Emission Intensity", "intensity_date": "2025-12-31"},
    "IT": {"gco2_per_kwh": 286.0, "source": "EEA Electricity Emission Intensity", "intensity_date": "2025-12-31"},
    "DE": {"gco2_per_kwh": 334.0, "source": "EEA / UBA Electricity Emission Intensity", "intensity_date": "2025-12-31"},
    "PL": {"gco2_per_kwh": 615.0, "source": "EEA Electricity Emission Intensity", "intensity_date": "2025-12-31"},
}


class CarbonShowbackError(ValueError):
    """Raised when energy or grid-intensity inputs are invalid."""


def _finite_float(raw, field: str, *, minimum: float | None = None, maximum: float | None = None, strict_min: bool = False) -> float:
    if isinstance(raw, bool):
        raise CarbonShowbackError(f"{field} must be a finite number, got {raw!r}")
    try:
        val = float(raw)
    except (TypeError, ValueError):
        raise CarbonShowbackError(f"{field} must be a finite number, got {raw!r}") from None
    if not math.isfinite(val):
        raise CarbonShowbackError(f"{field} must be finite, got {raw!r}")
    if minimum is not None and (val <= minimum if strict_min else val < minimum):
        raise CarbonShowbackError(f"{field} out of range: {val}")
    if maximum is not None and val > maximum:
        raise CarbonShowbackError(f"{field} out of range: {val}")
    return val


def lookup_grid_intensity(country: str) -> dict:
    """Return dated, sourced grid carbon intensity (gCO2e/kWh) for an EU hosting country."""
    code = str(country or "").strip().upper()
    if code not in GRID_INTENSITY_GCO2_PER_KWH:
        raise CarbonShowbackError(
            f"Unknown grid intensity country {code!r}; supported: {sorted(GRID_INTENSITY_GCO2_PER_KWH)}"
        )
    return {"country": code, **GRID_INTENSITY_GCO2_PER_KWH[code]}


def watts_to_monthly_kwh(watts: float, *, pue: float = 1.0, hours: float = HOURS_PER_MONTH) -> float:
    """Convert average server power (Watts) and datacenter PUE to monthly electricity (kWh)."""
    w = _finite_float(watts, "watts", minimum=0.0)
    p = _finite_float(pue, "pue", minimum=1.0, maximum=3.0)
    h = _finite_float(hours, "hours", minimum=0.0, strict_min=True)
    return round(w * p * h / 1000.0, 4)


def _build_carbon_node_map(nodes: list[dict], workloads: list[dict], pue: float) -> tuple[dict[str, dict], float]:
    node_map: dict[str, dict] = {}
    total_kwh = 0.0
    for n in nodes:
        nid = str(n["node"])
        kwh = watts_to_monthly_kwh(n["average_watts"], pue=pue)
        cpu_cap = _finite_float(n["allocatable_cpu"], f"node {nid!r} allocatable_cpu", minimum=0.0, strict_min=True)
        mem_cap = _finite_float(n["allocatable_memory_gib"], f"node {nid!r} allocatable_memory_gib", minimum=0.0, strict_min=True)
        node_map[nid] = {"kwh": kwh, "cpu_cap": cpu_cap, "mem_cap": mem_cap, "used_cpu": 0.0, "used_mem": 0.0}
        total_kwh += kwh

    # Sum allocations per node to guard against over-100% bursting sums (same rule as Cost Showback)
    for w in workloads:
        nid = str(w["node"])
        if nid not in node_map:
            raise CarbonShowbackError(f"Workload references unknown node {nid!r}")
        node_map[nid]["used_cpu"] += _finite_float(w.get("cpu_cores", 0.0), "cpu_cores", minimum=0.0)
        node_map[nid]["used_mem"] += _finite_float(w.get("memory_gib", 0.0), "memory_gib", minimum=0.0)
    return node_map, total_kwh


def compute_carbon_showback(
    *,
    nodes: list[dict],
    workloads: list[dict],
    country: str = "FR",
    pue: float = 1.2,
    intensity_override: dict | None = None,
) -> dict:
    """Allocate monthly kWh and Scope 2 kgCO2e across namespaces and workloads.

    Each node entry: {node, average_watts, allocatable_cpu, allocatable_memory_gib}.
    Each workload entry: {node, namespace, workload, cpu_cores, memory_gib}.
    Idle server energy is reported explicitly so allocated + idle == total server kWh.
    """
    if not nodes:
        raise CarbonShowbackError("At least one node power measurement is required")
    grid = dict(intensity_override) if intensity_override else lookup_grid_intensity(country)
    gco2 = _finite_float(grid["gco2_per_kwh"], "gco2_per_kwh", minimum=0.0)
    node_map, total_kwh = _build_carbon_node_map(nodes, workloads, pue)

    ns_kwh: dict[str, float] = {}
    wl_rows = []
    allocated_kwh = 0.0
    for w in workloads:
        nid = str(w["node"])
        nm = node_map[nid]
        cpu_denom = max(nm["cpu_cap"], nm["used_cpu"])
        mem_denom = max(nm["mem_cap"], nm["used_mem"])
        cpu_share = _finite_float(w.get("cpu_cores", 0.0), "cpu_cores", minimum=0.0) / cpu_denom
        mem_share = _finite_float(w.get("memory_gib", 0.0), "memory_gib", minimum=0.0) / mem_denom
        share = CPU_WEIGHT * cpu_share + MEM_WEIGHT * mem_share
        wkwh = nm["kwh"] * share
        wkg = wkwh * gco2 / 1000.0
        ns = str(w["namespace"])
        ns_kwh[ns] = ns_kwh.get(ns, 0.0) + wkwh
        allocated_kwh += wkwh
        wl_rows.append({
            "node": nid,
            "namespace": ns,
            "workload": str(w.get("workload") or "unknown"),
            "kwh_monthly": round(wkwh, 4),
            "kgco2e_monthly": round(wkg, 4),
        })

    idle_kwh = max(0.0, total_kwh - allocated_kwh)
    total_kg = total_kwh * gco2 / 1000.0
    allocated_kg = allocated_kwh * gco2 / 1000.0
    idle_kg = idle_kwh * gco2 / 1000.0

    namespaces_out = [
        {
            "namespace": ns,
            "kwh_monthly": round(kwh, 4),
            "kgco2e_monthly": round(kwh * gco2 / 1000.0, 4),
        }
        for ns, kwh in sorted(ns_kwh.items())
    ]

    return {
        "country": grid.get("country", country),
        "gco2_per_kwh": gco2,
        "intensity_source": grid.get("source", "custom"),
        "intensity_date": grid.get("intensity_date", ""),
        "pue": float(pue),
        "total_kwh_monthly": round(total_kwh, 4),
        "allocated_kwh_monthly": round(allocated_kwh, 4),
        "idle_kwh_monthly": round(idle_kwh, 4),
        "total_kgco2e_monthly": round(total_kg, 4),
        "allocated_kgco2e_monthly": round(allocated_kg, 4),
        "idle_kgco2e_monthly": round(idle_kg, 4),
        "conserves_energy_total": abs((allocated_kwh + idle_kwh) - total_kwh) < 1e-6,
        "namespaces": namespaces_out,
        "workloads": wl_rows,
    }


def _md_cell(val: object) -> str:
    return _cv_md_cell(val, escape_backslashes=False, escape_backticks=True)


def render_markdown_report(report: dict) -> str:
    """Render a CSRD / GHG Protocol Scope 2 monthly sustainability showback table."""
    lines = [
        "## Monthly Energy and Carbon Showback (Scope 2)",
        "",
        f"- **Grid intensity:** {report['gco2_per_kwh']:.1f} gCO2e/kWh ({_md_cell(report['country'])}, {_md_cell(report['intensity_source'])}, dated {_md_cell(report['intensity_date'])})",
        f"- **Datacenter PUE:** {report['pue']:.2f}",
        f"- **Total platform energy:** {report['total_kwh_monthly']:.2f} kWh/month ({report['total_kgco2e_monthly']:.3f} kgCO2e/month)",
        "",
        "| Namespace | Energy (kWh/month) | Carbon (kgCO2e/month) |",
        "| --- | ---: | ---: |",
    ]
    for ns in report["namespaces"]:
        lines.append(f"| `{_md_cell(ns['namespace'])}` | {ns['kwh_monthly']:.2f} | {ns['kgco2e_monthly']:.3f} |")
    lines.append(f"| _Idle capacity_ | {report['idle_kwh_monthly']:.2f} | {report['idle_kgco2e_monthly']:.3f} |")
    lines.append(f"| **Platform total** | **{report['total_kwh_monthly']:.2f}** | **{report['total_kgco2e_monthly']:.3f}** |")
    return "\n".join(lines) + "\n"
