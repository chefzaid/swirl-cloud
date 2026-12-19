#!/usr/bin/env python3
"""Multi-architecture (x86_64 + arm64) scheduling guard, control-plane policy,
multi-arch CI builder snippet, and image readiness audit (TODO §57).
"""

from __future__ import annotations

import pathlib
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
LIB_DIR = pathlib.Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import cloud_control_plane as cp  # noqa: E402
import cloud_placement  # noqa: E402

ARCH_ALIASES = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "linux/amd64": "x86_64",
    "arm64": "arm64",
    "aarch64": "arm64",
    "linux/arm64": "arm64",
}

SUPPORTED_WORKER_ARCHES = frozenset({"x86_64", "arm64"})
QUALIFIED_CONTROL_PLANE_ARCHES = frozenset({"x86_64"})


class ArchMismatchError(ValueError):
    """Raised when workload, image, or node role architecture violates policy."""


def normalize_arch(arch: str) -> str:
    key = str(arch or "").strip().lower()
    if key not in ARCH_ALIASES:
        raise ArchMismatchError(f"Unsupported architecture {arch!r}; expected x86_64/amd64 or arm64/aarch64")
    return ARCH_ALIASES[key]


def assert_node_role_arch(
    node_role: str,
    arch: str,
    *,
    allow_experimental_arm64_cp: bool = False,
) -> str:
    """Enforce that control planes stay x86_64 while workers/hypervisors accept x86_64 and arm64."""
    if not isinstance(allow_experimental_arm64_cp, bool):
        raise ArchMismatchError("allow_experimental_arm64_cp must be a boolean")
    norm = normalize_arch(arch)
    role = str(node_role or "").strip().lower()
    if role == "control-plane":
        if norm not in QUALIFIED_CONTROL_PLANE_ARCHES and allow_experimental_arm64_cp is not True:
            raise ArchMismatchError(
                f"Control-plane nodes must run x86_64 until arm64 is qualified (got {norm!r})"
            )
        return norm
    if role in ("worker", "hypervisor"):
        if norm not in SUPPORTED_WORKER_ARCHES:
            raise ArchMismatchError(f"Unsupported {role} architecture {norm!r}")
        return norm
    raise ArchMismatchError(f"Unknown node role {node_role!r}")


def select_arch_matching_host(
    plane: cp.CloudControlPlane,
    *,
    region: str,
    workload_arch: str,
    vcpu: float,
    memory_mib: int,
    disk_gib: int,
    gpus: int = 0,
) -> dict:
    """Place a workload strictly onto a ready host matching its exact CPU architecture."""
    norm_arch = normalize_arch(workload_arch)
    hosts = plane.list_hosts(region=region, actor="scheduler", role="owner")
    matching = [h for h in hosts if h["status"] == "ready" and normalize_arch(h["arch"]) == norm_arch]
    if not matching:
        raise ArchMismatchError(
            f"No ready {norm_arch} hosts enrolled in region {region!r}; refusing cross-architecture placement"
        )
    usage_by_host = {
        h["id"]: {
            "vcpu": float(h.get("used", {}).get("vcpu", 0.0)),
            "memory_mib": int(h.get("used", {}).get("memory_mib", 0)),
            "disk_gib": int(h.get("used", {}).get("disk_gib", 0)),
            "gpus": int(h.get("used", {}).get("gpus", 0)),
        }
        for h in matching
    }
    return cloud_placement.select_host(
        matching,
        usage_by_host,
        region=region,
        arch=norm_arch,
        demand={
            "vcpu": float(vcpu),
            "memory_mib": int(memory_mib),
            "disk_gib": int(disk_gib),
            "gpus": int(gpus),
        },
    )


def render_multiarch_ci_job(image_ref: str, *, platforms: tuple[str, ...] = ("linux/amd64", "linux/arm64")) -> dict:
    """Render a rootless GitLab CI job snippet building a dual-arch OCI manifest list."""
    plat_list = ",".join(platforms)
    return {
        "stage": "build",
        "variables": {
            "IMAGE_REF": image_ref,
            "TARGET_PLATFORMS": plat_list,
        },
        "script": [
            "buildah manifest create \"$IMAGE_REF\"",
            "for plat in $(printf '%s' \"$TARGET_PLATFORMS\" | tr ',' ' '); do "
            "buildah build --platform \"$plat\" --manifest \"$IMAGE_REF\" .; done",
            "buildah manifest push --all --digestfile=image.digest \"$IMAGE_REF\" \"docker://$IMAGE_REF\"",
        ],
        "artifacts": {"paths": ["image.digest"]},
    }


def audit_arm64_image_readiness(licence_file: pathlib.Path | None = None) -> dict:
    """Summarize multi-arch readiness across components listed in config/third-party-licences.yaml."""
    path = licence_file or (ROOT / "config/third-party-licences.yaml")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    components = data.get("components") or data.get("items") or []
    total = len(components)
    explicit_x86_only = [
        c.get("name", "unknown")
        for c in components
        if isinstance(c, dict) and c.get("arm64") is False
    ]
    return {
        "source": str(path),
        "total_components": total,
        "explicit_x86_only": sorted(explicit_x86_only),
        "arm64_eligible_count": total - len(explicit_x86_only),
    }
