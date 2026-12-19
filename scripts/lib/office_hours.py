#!/usr/bin/env python3
"""Office-hours non-production scaling scheduler & capacity-reclaim reporter (TODO §45).

Scales non-production workloads (`int`, `uat`, `preview`, `dev`) to zero outside
declared office hours (timezone-aware, respecting holidays and active wake overrides),
strictly protects `prod` from automated office-hours shutdown, and quantifies
reclaimed monthly vCPU/RAM hours for Capacity Planning.
"""

from __future__ import annotations

from datetime import datetime, time
from zoneinfo import ZoneInfo

NON_PROD_ENVS = frozenset({"int", "uat", "preview", "dev", "sandbox"})
PROD_ENVS = frozenset({"prod", "production"})


class OfficeHoursError(ValueError):
    pass


def define_schedule(
    *,
    name: str,
    timezone_name: str = "Europe/Paris",
    weekdays: tuple[int, ...] = (0, 1, 2, 3, 4),
    start_hour: int = 8,
    end_hour: int = 19,
    holidays: list[str] | None = None,
) -> dict:
    """Validate and create a reusable office-hours window definition."""
    if not name or not name.strip():
        raise OfficeHoursError("Schedule name is required")
    clean_tz = str(timezone_name or "").strip()
    try:
        ZoneInfo(clean_tz)
    except Exception as exc:
        raise OfficeHoursError(f"Unknown IANA timezone {timezone_name!r}: {exc}") from exc
    if not weekdays or any(isinstance(d, bool) or not isinstance(d, int) or d not in range(7) for d in weekdays):
        raise OfficeHoursError("weekdays must contain integers in 0..6 (Mon..Sun)")
    if isinstance(start_hour, bool) or isinstance(end_hour, bool) or not (0 <= int(start_hour) < int(end_hour) <= 24):
        raise OfficeHoursError(f"start_hour ({start_hour}) must be < end_hour ({end_hour}) in 0..24")
    if holidays is not None and (isinstance(holidays, (str, bytes)) or not isinstance(holidays, (list, tuple, set))):
        raise OfficeHoursError("holidays must be a list of ISO date strings")

    return {
        "name": name.strip(),
        "timezone": clean_tz,
        "weekdays": sorted(set(int(d) for d in weekdays)),
        "start_hour": int(start_hour),
        "end_hour": int(end_hour),
        "holidays": sorted(set(str(h) for h in (holidays or []))),
    }


def is_within_office_hours(schedule: dict, at_utc: datetime) -> bool:
    """Evaluate whether a UTC timestamp falls inside the schedule's local working hours."""
    tz = ZoneInfo(schedule["timezone"])
    local_dt = at_utc.astimezone(tz)
    if local_dt.date().isoformat() in schedule.get("holidays", []):
        return False
    if local_dt.weekday() not in schedule["weekdays"]:
        return False
    start_t = time(schedule["start_hour"], 0)
    end_t = time(23, 59, 59) if schedule["end_hour"] == 24 else time(schedule["end_hour"], 0)
    return start_t <= local_dt.time() < end_t


def evaluate_workload_scaling(
    workloads: list[dict],
    schedule: dict,
    *,
    at_utc: datetime,
    allow_prod_scale_down: bool = False,
) -> list[dict]:
    """Compute target replicas for each workload while strictly protecting `prod`."""
    in_hours = is_within_office_hours(schedule, at_utc)
    decisions = []
    for wl in workloads:
        env = str(wl.get("env", "")).strip().lower()
        raw_reps = wl.get("base_replicas", 1)
        if isinstance(raw_reps, bool) or int(raw_reps) < 0:
            raise OfficeHoursError(f"Invalid base_replicas {raw_reps!r}")
        base_replicas = int(raw_reps)
        override_until = wl.get("wake_override_until")
        override_active = False
        if override_until:
            until_dt = datetime.fromisoformat(str(override_until).replace("Z", "+00:00"))
            override_active = at_utc < until_dt

        if env in PROD_ENVS and allow_prod_scale_down is not True:
            target = base_replicas
            action = "keep_prod_running"
        elif env not in NON_PROD_ENVS and env not in PROD_ENVS:
            raise OfficeHoursError(f"Unknown workload environment {env!r}")
        elif in_hours or override_active:
            target = base_replicas
            action = "wake_override" if (override_active and not in_hours) else "office_hours_active"
        else:
            target = 0
            action = "scale_to_zero"

        decisions.append(
            {
                "name": wl["name"],
                "env": env,
                "base_replicas": base_replicas,
                "target_replicas": target,
                "action": action,
                "vcpu_per_replica": float(wl.get("vcpu_per_replica", 0.0)),
                "memory_mib_per_replica": int(wl.get("memory_mib_per_replica", 0)),
            }
        )
    return decisions


def estimate_monthly_reclaimed_capacity(workloads: list[dict], schedule: dict) -> dict:
    """Estimate monthly vCPU-hours and GiB-hours reclaimed by office-hours scale-to-zero."""
    active_hours_per_week = len(schedule["weekdays"]) * (schedule["end_hour"] - schedule["start_hour"])
    off_ratio = round(max(0.0, (168.0 - active_hours_per_week) / 168.0), 4)
    hours_per_month = 730.0
    off_hours_per_month = round(hours_per_month * off_ratio, 2)

    reclaimed_vcpu = 0.0
    reclaimed_mem_mib = 0
    eligible = 0
    for wl in workloads:
        if str(wl.get("env", "")).strip().lower() in PROD_ENVS:
            continue
        eligible += 1
        reps = int(wl.get("base_replicas", 1))
        reclaimed_vcpu += float(wl.get("vcpu_per_replica", 0.0)) * reps
        reclaimed_mem_mib += int(wl.get("memory_mib_per_replica", 0)) * reps

    return {
        "schedule": schedule["name"],
        "eligible_workloads": eligible,
        "off_hours_ratio": off_ratio,
        "off_hours_per_month": off_hours_per_month,
        "peak_reclaimed_vcpu": round(reclaimed_vcpu, 2),
        "peak_reclaimed_memory_gib": round(reclaimed_mem_mib / 1024.0, 2),
        "monthly_reclaimed_vcpu_hours": round(reclaimed_vcpu * off_hours_per_month, 2),
        "monthly_reclaimed_gib_hours": round((reclaimed_mem_mib / 1024.0) * off_hours_per_month, 2),
    }
