#!/usr/bin/env python3
"""Multi-service project deployment order & Argo CD sync-wave DAG planner (TODO §52).

Orders project services across canonical lifecycle stages (`data` -> `jobs` ->
`backends` -> `frontends`) plus explicit `depends_on` edges, rejects cycles and
stage inversions, emits Argo CD sync-wave annotations, and computes reverse stop order.
"""

from __future__ import annotations

STAGES = ("data", "jobs", "backends", "frontends")
STAGE_INDEX = {stage: idx for idx, stage in enumerate(STAGES)}


class DeploymentOrderError(ValueError):
    pass


def _validate_service_dependencies(by_name: dict[str, dict]) -> None:
    """Validate references & forbid stage inversions (earlier stage depending on later stage)."""
    for svc in by_name.values():
        for dep in svc["depends_on"]:
            if dep == svc["name"]:
                raise DeploymentOrderError(f"Service {svc['name']!r} cannot depend on itself")
            if dep not in by_name:
                raise DeploymentOrderError(f"Service {svc['name']!r} depends on unknown service {dep!r}")
            if by_name[dep]["stage_rank"] > svc["stage_rank"]:
                raise DeploymentOrderError(
                    f"Stage inversion: {svc['name']!r} ({svc['stage']}) cannot depend on "
                    f"later stage {dep!r} ({by_name[dep]['stage']})"
                )


def _index_and_validate_services(services: list[dict]) -> dict[str, dict]:
    by_name: dict[str, dict] = {}
    for raw in services:
        name = str(raw.get("name", "")).strip()
        stage = str(raw.get("stage", "")).strip().lower()
        if not name or name in by_name:
            raise DeploymentOrderError(f"Missing or duplicate service name {name!r}")
        if stage not in STAGE_INDEX:
            raise DeploymentOrderError(f"Service {name!r} invalid stage {stage!r}; allowed: {list(STAGES)}")
        deps = sorted({str(d).strip() for d in (raw.get("depends_on") or []) if str(d).strip()})
        by_name[name] = {
            "name": name,
            "stage": stage,
            "stage_rank": STAGE_INDEX[stage],
            "depends_on": deps,
            "health_check": str(raw.get("health_check", "ready")),
        }

    _validate_service_dependencies(by_name)
    return by_name


def plan_deployment_waves(services: list[dict]) -> dict:
    """Validate service dependencies and return deterministic start/stop waves."""
    if not services:
        raise DeploymentOrderError("At least one service is required")
    by_name = _index_and_validate_services(services)

    # Compute waves respecting both stage order and intra-stage DAG dependencies
    waves: list[dict] = []
    completed: set[str] = set()
    wave_number = 0

    for stage in STAGES:
        pending = {name for name, s in by_name.items() if s["stage"] == stage}
        while pending:
            ready = sorted(
                name for name in pending
                if all(dep in completed for dep in by_name[name]["depends_on"])
            )
            if not ready:
                raise DeploymentOrderError(
                    f"Dependency cycle detected in stage {stage!r} among {sorted(pending)}"
                )
            waves.append(
                {
                    "wave": wave_number,
                    "stage": stage,
                    "argocd_sync_wave": str(wave_number),
                    "services": ready,
                    "wait_for_healthy": True,
                }
            )
            completed.update(ready)
            pending.difference_update(ready)
            wave_number += 1

    stop_waves = [
        {
            "wave": idx,
            "stage": w["stage"],
            "services": list(reversed(w["services"])),
        }
        for idx, w in enumerate(reversed(waves))
    ]
    sync_wave_annotations = {
        svc: w["argocd_sync_wave"]
        for w in waves
        for svc in w["services"]
    }

    return {
        "total_services": len(by_name),
        "start_waves": waves,
        "stop_waves": stop_waves,
        "argocd_sync_waves": sync_wave_annotations,
    }


def simulate_staged_deploy(plan: dict, *, failing_services: set[str] | None = None) -> dict:
    """Execute a staged plan sequentially, halting downstream waves on first failure."""
    failing = set(failing_services or set())
    started: list[str] = []
    skipped: list[str] = []
    failed_service = None

    for wave in plan["start_waves"]:
        if failed_service is not None:
            skipped.extend(wave["services"])
            continue
        for svc in wave["services"]:
            if svc in failing:
                failed_service = svc
            else:
                started.append(svc)

    return {
        "succeeded": failed_service is None,
        "failed_service": failed_service,
        "started": started,
        "skipped": skipped,
    }
