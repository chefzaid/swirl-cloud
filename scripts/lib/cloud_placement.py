#!/usr/bin/env python3
"""Hypervisor host placement, overcommit accounting and maintenance drain (ADR 0043, TODO §54).

Selects eligible ready hosts by region, architecture, free effective CPU
(respecting each size's overcommitRatio), memory, disk, GPUs and anti-affinity
spread. Never overcommits a host beyond a size's declared ratio.
"""


import math


class CapacityError(RuntimeError):
    """Raised when no eligible host has capacity for placement or evacuation."""


def _overcommit_ratio(size_entry):
    raw = size_entry.get("overcommitRatio", 1.0)
    if isinstance(raw, bool):
        raise ValueError("overcommitRatio must be a positive finite number, not bool")
    ratio = float(raw)
    if not math.isfinite(ratio) or ratio <= 0.0:
        raise ValueError(f"overcommitRatio must be positive and finite, got {ratio}")
    return ratio


def effective_demand(kind, size_entry, spec=None):
    """Return physical host demand dict for one resource."""
    spec = spec or {}
    if kind in ("network", "firewall", "bucket"):
        return {"vcpu": 0.0, "memory_mib": 0, "disk_gib": 0, "gpus": 0}
    if kind == "volume":
        return {"vcpu": 0.0, "memory_mib": 0, "disk_gib": int(size_entry["sizeGiB"]), "gpus": 0}
    if kind == "vm":
        ratio = _overcommit_ratio(size_entry)
        raw_gpus = spec.get("gpus", 0)
        if isinstance(raw_gpus, bool):
            raise ValueError("gpus must be a non-negative integer")
        gpus = int(raw_gpus)
        if gpus < 0:
            raise ValueError(f"gpus must be non-negative, got {gpus}")
        return {
            "vcpu": round(float(size_entry["vcpu"]) / ratio, 4),
            "memory_mib": int(size_entry["memoryMiB"]),
            "disk_gib": int(size_entry["rootDiskGiB"]),
            "gpus": gpus,
        }
    if kind == "runner":
        ratio = _overcommit_ratio(size_entry)
        return {
            "vcpu": round(float(size_entry["vcpu"]) / ratio, 4),
            "memory_mib": int(size_entry["memoryMiB"]),
            "disk_gib": int(size_entry["ephemeralDiskGiB"]),
            "gpus": 0,
        }
    if kind == "postgres":
        ratio = _overcommit_ratio(size_entry)
        return {
            "vcpu": round(float(size_entry["vcpu"]) / ratio, 4),
            "memory_mib": int(size_entry["memoryMiB"]),
            "disk_gib": int(size_entry["storageGiB"]),
            "gpus": 0,
        }
    if kind == "kubernetes":
        ratio = _overcommit_ratio(size_entry)
        return {
            "vcpu": round(float(size_entry["workerVcpu"]) / ratio, 4),
            "memory_mib": int(size_entry["workerMemoryMiB"]),
            "disk_gib": int(size_entry["workerDiskGiB"]),
            "gpus": 0,
        }
    return {"vcpu": 0.0, "memory_mib": 0, "disk_gib": 0, "gpus": 0}


def select_host(hosts, usage_by_host, *, region, arch="x86_64", demand,
                avoid_host_ids=None, exclude_host_ids=None):
    """Choose the best ready host for demand, honoring anti-affinity and strict capacity bounds."""
    avoid = set(avoid_host_ids or ())
    exclude = set(exclude_host_ids or ())
    candidates = []
    for host in hosts:
        if host["status"] != "ready":
            continue
        if host["id"] in exclude:
            continue
        if host["region"] != region or host["arch"] != arch:
            continue
        used = usage_by_host.get(host["id"], {"vcpu": 0.0, "memory_mib": 0, "disk_gib": 0, "gpus": 0})
        free_vcpu = float(host["total_vcpu"]) - float(used["vcpu"])
        free_mem = int(host["total_memory_mib"]) - int(used["memory_mib"])
        free_disk = int(host["total_disk_gib"]) - int(used["disk_gib"])
        free_gpus = int(host["total_gpus"]) - int(used["gpus"])
        if (free_vcpu + 1e-6 < demand["vcpu"] or free_mem < demand["memory_mib"]
                or free_disk < demand["disk_gib"] or free_gpus < demand["gpus"]):
            continue
        # Score: prefer hosts outside avoid_host_ids (anti-affinity), then highest free memory & vCPU.
        anti_affinity_ok = 1 if host["id"] not in avoid else 0
        candidates.append(((anti_affinity_ok, free_mem, free_vcpu, free_disk, host["name"]), host))

    if not candidates:
        raise CapacityError(
            f"No ready {arch} host in region {region!r} can fit demand "
            f"(vcpu={demand['vcpu']}, memory_mib={demand['memory_mib']}, disk_gib={demand['disk_gib']}, gpus={demand['gpus']})"
        )
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]
