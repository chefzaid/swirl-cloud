#!/usr/bin/env python3
"""Shared & sleeping GPU endpoint scheduler with priority queueing and multi-project cost showback (TODO §58)."""

from __future__ import annotations

from dataclasses import dataclass, field
import math


class GpuCapacityError(ValueError):
    """Raised when a model cannot fit on a GPU even alone or parameters are invalid."""


@dataclass
class GpuModelEndpoint:
    endpoint_id: str
    org_id: str
    project_id: str
    model_id: str
    vram_mib: int
    priority: int = 50  # Higher wins
    idle_timeout_seconds: int = 900
    state: str = "sleeping"  # sleeping | loaded
    last_request_ts: float = 0.0
    loaded_since_ts: float = 0.0
    reload_count: int = 0
    last_reload_latency_ms: int = 0


@dataclass
class SharedGpuPool:
    gpu_id: str
    gpu_model: str
    vram_mib: int
    hourly_cost_eur: float
    max_slices: int = 4
    endpoints: dict[str, GpuModelEndpoint] = field(default_factory=dict)
    pending_queue: list[dict] = field(default_factory=list)
    usage_records: list[dict] = field(default_factory=list)

    def __post_init__(self) -> None:
        if isinstance(self.vram_mib, bool) or not isinstance(self.vram_mib, int) or self.vram_mib <= 0:
            raise GpuCapacityError(f"vram_mib must be a positive integer, got {self.vram_mib!r}")
        if (
            isinstance(self.hourly_cost_eur, bool)
            or not math.isfinite(float(self.hourly_cost_eur))
            or float(self.hourly_cost_eur) < 0
        ):
            raise GpuCapacityError(f"hourly_cost_eur must be a finite non-negative number, got {self.hourly_cost_eur!r}")
        if isinstance(self.max_slices, bool) or not isinstance(self.max_slices, int) or self.max_slices < 1:
            raise GpuCapacityError(f"max_slices must be an integer >= 1, got {self.max_slices!r}")

    def register_endpoint(self, ep: GpuModelEndpoint) -> None:
        if isinstance(ep.vram_mib, bool) or not isinstance(ep.vram_mib, int) or ep.vram_mib <= 0 or ep.vram_mib > self.vram_mib:
            raise GpuCapacityError(
                f"Model {ep.model_id!r} needs {ep.vram_mib} MiB VRAM, exceeding GPU {self.gpu_id!r} ({self.vram_mib} MiB)"
            )
        if isinstance(ep.idle_timeout_seconds, bool) or not isinstance(ep.idle_timeout_seconds, int) or ep.idle_timeout_seconds < 0:
            raise GpuCapacityError(f"idle_timeout_seconds must be a non-negative integer, got {ep.idle_timeout_seconds!r}")
        self.endpoints[ep.endpoint_id] = ep

    def loaded_endpoints(self) -> list[GpuModelEndpoint]:
        return [e for e in self.endpoints.values() if e.state == "loaded"]

    def used_vram_mib(self) -> int:
        return sum(e.vram_mib for e in self.loaded_endpoints())

    def _evict_idle_for(self, needed_vram: int, need_slice: bool, now: float) -> None:
        candidates = sorted(
            [e for e in self.loaded_endpoints() if (now - e.last_request_ts) >= e.idle_timeout_seconds],
            key=lambda e: (e.priority, e.last_request_ts),
        )
        for cand in candidates:
            if (self.vram_mib - self.used_vram_mib()) >= needed_vram and (
                not need_slice or len(self.loaded_endpoints()) < self.max_slices
            ):
                break
            self._unload_endpoint(cand, now)

    def _unload_endpoint(self, ep: GpuModelEndpoint, now: float) -> None:
        if ep.state == "loaded":
            residency = max(0.0, now - ep.loaded_since_ts)
            if residency > 0:
                self.usage_records.append({
                    "org_id": ep.org_id,
                    "project_id": ep.project_id,
                    "endpoint_id": ep.endpoint_id,
                    "model_id": ep.model_id,
                    "vram_share": ep.vram_mib / self.vram_mib,
                    "gpu_seconds": round(residency * (ep.vram_mib / self.vram_mib), 4),
                    "reason": "residency",
                })
            ep.state = "sleeping"
            ep.loaded_since_ts = 0.0

    def sweep_idle(self, now: float) -> list[str]:
        """Unload all endpoints idle past their idle_timeout_seconds."""
        if isinstance(now, bool) or not math.isfinite(float(now)):
            raise GpuCapacityError(f"now must be a finite number, got {now!r}")
        unloaded: list[str] = []
        for ep in list(self.loaded_endpoints()):
            if (now - ep.last_request_ts) >= ep.idle_timeout_seconds:
                self._unload_endpoint(ep, now)
                unloaded.append(ep.endpoint_id)
        return unloaded

    def _validate_invoke_args(self, endpoint_id: str, now: float, duration_seconds: float, reload_latency_ms: int):
        ep = self.endpoints.get(endpoint_id)
        if ep is None:
            raise GpuCapacityError(f"Unknown endpoint {endpoint_id!r}")
        if isinstance(now, bool) or not math.isfinite(float(now)):
            raise GpuCapacityError(f"now must be a finite number, got {now!r}")
        if isinstance(duration_seconds, bool) or not math.isfinite(float(duration_seconds)) or float(duration_seconds) < 0:
            raise GpuCapacityError(f"duration_seconds must be a finite non-negative number, got {duration_seconds!r}")
        if isinstance(reload_latency_ms, bool) or not isinstance(reload_latency_ms, int) or reload_latency_ms < 0:
            raise GpuCapacityError(f"reload_latency_ms must be a non-negative integer, got {reload_latency_ms!r}")
        return ep

    def invoke(
        self,
        endpoint_id: str,
        *,
        now: float,
        duration_seconds: float = 1.0,
        reload_latency_ms: int = 2400,
    ) -> dict:
        """Serve an inference request: wake/load if fits, evict idle if needed, or enqueue by priority."""
        ep = self._validate_invoke_args(endpoint_id, now, duration_seconds, reload_latency_ms)

        cold_start_ms = 0
        if ep.state != "loaded":
            need_slice = len(self.loaded_endpoints()) >= self.max_slices
            if (self.vram_mib - self.used_vram_mib()) < ep.vram_mib or need_slice:
                self._evict_idle_for(ep.vram_mib, need_slice, now)
            if (self.vram_mib - self.used_vram_mib()) < ep.vram_mib or len(self.loaded_endpoints()) >= self.max_slices:
                # GPU busy with active models: queue with project priority instead of failing
                ticket = {
                    "endpoint_id": endpoint_id,
                    "project_id": ep.project_id,
                    "priority": ep.priority,
                    "queued_at": now,
                    "duration_seconds": duration_seconds,
                }
                self.pending_queue.append(ticket)
                self.pending_queue.sort(key=lambda t: (-t["priority"], t["queued_at"]))
                return {"status": "queued", "queue_position": self.pending_queue.index(ticket) + 1}

            ep.state = "loaded"
            ep.loaded_since_ts = now
            ep.reload_count += 1
            ep.last_reload_latency_ms = int(reload_latency_ms)
            cold_start_ms = int(reload_latency_ms)

        ep.last_request_ts = now + duration_seconds
        vram_share = ep.vram_mib / self.vram_mib
        self.usage_records.append({
            "org_id": ep.org_id,
            "project_id": ep.project_id,
            "endpoint_id": ep.endpoint_id,
            "model_id": ep.model_id,
            "vram_share": vram_share,
            "gpu_seconds": round(duration_seconds * vram_share, 4),
            "reason": "inference",
        })
        return {
            "status": "served",
            "endpoint_id": endpoint_id,
            "model_id": ep.model_id,
            "cold_start_ms": cold_start_ms,
            "loaded_models_on_gpu": len(self.loaded_endpoints()),
            "used_vram_mib": self.used_vram_mib(),
        }

    def showback_report(self, *, total_period_hours: float = 1.0) -> dict:
        """Split GPU cost across projects proportional to weighted GPU-seconds consumed."""
        if isinstance(total_period_hours, bool) or not math.isfinite(float(total_period_hours)) or float(total_period_hours) < 0:
            raise GpuCapacityError(f"total_period_hours must be a finite non-negative number, got {total_period_hours!r}")
        total_cost_eur = round(self.hourly_cost_eur * total_period_hours, 2)
        by_project: dict[str, dict] = {}
        total_gpu_seconds = 0.0
        for rec in self.usage_records:
            pid = rec["project_id"]
            gs = float(rec["gpu_seconds"])
            total_gpu_seconds += gs
            entry = by_project.setdefault(pid, {"gpu_seconds": 0.0, "models": set()})
            entry["gpu_seconds"] = round(entry["gpu_seconds"] + gs, 4)
            entry["models"].add(rec["model_id"])

        projects_out: dict[str, dict] = {}
        allocated_sum = 0.0
        sorted_pids = sorted(by_project)
        for idx, pid in enumerate(sorted_pids):
            gs = by_project[pid]["gpu_seconds"]
            share = (gs / total_gpu_seconds) if total_gpu_seconds > 0 else 0.0
            if total_gpu_seconds <= 0:
                cost = 0.0
            elif idx == len(sorted_pids) - 1 and sorted_pids:
                cost = round(total_cost_eur - allocated_sum, 2)
            else:
                cost = round(total_cost_eur * share, 2)
                allocated_sum = round(allocated_sum + cost, 2)
            projects_out[pid] = {
                "gpu_seconds": gs,
                "share_pct": round(share * 100.0, 2),
                "allocated_cost_eur": cost,
                "models": sorted(by_project[pid]["models"]),
            }

        return {
            "gpu_id": self.gpu_id,
            "gpu_model": self.gpu_model,
            "total_period_hours": total_period_hours,
            "total_gpu_cost_eur": total_cost_eur,
            "total_weighted_gpu_seconds": round(total_gpu_seconds, 4),
            "projects": projects_out,
        }
