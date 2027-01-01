#!/usr/bin/env python3
"""Preflight capability validator for registering existing external Kubernetes clusters (TODO §52 / ADR 0066).

Verifies Kubernetes >= 1.30, NetworkPolicy-enforcing CNI, CSI VolumeSnapshot
support, Ingress/Gateway availability, and metrics-server, while explicitly
marking host-level compliance controls as shared provider responsibility.
"""

from __future__ import annotations

import re

from cloud_validation import strict_bool as _cv_strict_bool  # noqa: E402

K8S_VER_RE = re.compile(r"^v?(\d+)\.(\d+)(?:\.\d+)?(?:[-+][A-Za-z0-9._-]+)?\Z")
POLICY_ENFORCING_CNIS = frozenset({"cilium", "calico", "kube-router", "antrea", "kube-ovn", "canal"})
HOST_LAYER_CONTROLS = (
    "host-hardening",
    "host-firewall",
    "integrity-monitoring",
    "patch-management",
)


class TargetClusterError(ValueError):
    """Raised when external target cluster metadata is malformed."""


def parse_k8s_minor(version: str) -> tuple[int, int]:
    if not isinstance(version, str):
        raise TargetClusterError(f"Unparseable Kubernetes version {version!r}")
    m = K8S_VER_RE.fullmatch(version.strip())
    if not m:
        raise TargetClusterError(f"Unparseable Kubernetes version {version!r}")
    return int(m.group(1)), int(m.group(2))


def _strict_bool(capabilities: dict, key: str, default: bool) -> bool:
    if key not in capabilities:
        return default
    return _cv_strict_bool(capabilities[key], f"Capability {key!r}", allow_none=False, error_cls=TargetClusterError)


def _parse_target_cluster_identity(capabilities: dict, allow_stateless_only: bool) -> tuple[str, str]:
    if not isinstance(capabilities, dict):
        raise TargetClusterError("capabilities must be a mapping")
    if not isinstance(allow_stateless_only, bool):
        raise TargetClusterError("allow_stateless_only must be a boolean")
    cluster_name = str(capabilities.get("name") or "").strip()
    if not cluster_name:
        raise TargetClusterError("Cluster name is required")
    return cluster_name, str(capabilities.get("provider") or "external-k8s").strip()


def evaluate_external_target_cluster(
    capabilities: dict,
    *,
    allow_stateless_only: bool = False,
) -> dict:
    """Evaluate an existing Kubernetes cluster against ADR 0066 mandatory capabilities."""
    cluster_name, provider = _parse_target_cluster_identity(capabilities, allow_stateless_only)
    major, minor = parse_k8s_minor(capabilities.get("kubernetes_version", ""))
    cni = str(capabilities.get("cni") or "").strip().lower()
    has_default_sc = _strict_bool(capabilities, "has_default_storage_class", False)
    has_snapshots = _strict_bool(capabilities, "has_volume_snapshot_class", False)
    has_ingress_or_gw = _strict_bool(capabilities, "has_ingress_or_gateway", False)
    has_metrics = _strict_bool(capabilities, "has_metrics_server", False)
    has_vap = _strict_bool(capabilities, "has_validating_admission_policy", major > 1 or minor >= 30)

    blockers = []
    warnings = []
    if (major, minor) < (1, 30):
        blockers.append(f"Kubernetes {major}.{minor} is below minimum 1.30 required for ValidatingAdmissionPolicy GA")
    if cni not in POLICY_ENFORCING_CNIS:
        blockers.append(
            f"CNI {cni!r} does not guarantee NetworkPolicy enforcement; require one of {sorted(POLICY_ENFORCING_CNIS)}"
        )
    if not has_ingress_or_gw:
        blockers.append("No IngressClass or GatewayClass detected; applications cannot expose HTTPS routes")
    if not has_vap:
        blockers.append("ValidatingAdmissionPolicy API is disabled on the target API server")

    if not has_default_sc or not has_snapshots:
        msg = "Target cluster lacks a default CSI StorageClass or VolumeSnapshotClass (stateful apps & snapshot checkpoints unavailable)"
        if allow_stateless_only:
            warnings.append(msg)
        else:
            blockers.append(msg)
    if not has_metrics:
        warnings.append("metrics-server is missing; HPA CPU/memory autoscaling will be unavailable")

    return {
        "cluster": cluster_name,
        "provider": provider,
        "kubernetesVersion": f"{major}.{minor}",
        "cni": cni,
        "admitted": len(blockers) == 0,
        "statelessOnly": allow_stateless_only and (not has_default_sc or not has_snapshots),
        "blockers": blockers,
        "warnings": warnings,
        "sharedResponsibilityHostControls": list(HOST_LAYER_CONTROLS),
    }
