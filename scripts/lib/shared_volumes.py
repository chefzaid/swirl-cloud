#!/usr/bin/env python3
"""Shared ReadWriteMany (RWX) file volume claim compiler & project quota check (TODO §56)."""

from __future__ import annotations

import pathlib
import re
import sys

LIB_DIR = pathlib.Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import cloud_control_plane as cp  # noqa: E402

RWX_STORAGE_CLASSES = {
    "longhorn-rwx": {
        "provisioner": "driver.longhorn.io",
        "protocol": "nfs-v4-share-manager",
        "supports_longhorn_backup": True,
        "min_gib": 5,
        "max_gib": 2000,
    },
    "nas-nfs": {
        "provisioner": "nfs.csi.k8s.io",
        "protocol": "nfs-v4-external-nas",
        "supports_longhorn_backup": False,
        "min_gib": 10,
        "max_gib": 10000,
    },
}

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,48}\Z")


class SharedVolumeError(ValueError):
    """Raised when an RWX shared file volume claim violates storage or quota rules."""


def _validate_shared_volume_size(storage_class: str, size_gib: int) -> tuple[dict, int]:
    if storage_class not in RWX_STORAGE_CLASSES:
        raise SharedVolumeError(
            f"StorageClass {storage_class!r} does not support ReadWriteMany; "
            f"choose one of {sorted(RWX_STORAGE_CLASSES)}"
        )
    sc = RWX_STORAGE_CLASSES[storage_class]
    if isinstance(size_gib, bool):
        raise SharedVolumeError("size_gib must be an integer")
    gib = int(size_gib)
    if gib < sc["min_gib"] or gib > sc["max_gib"]:
        raise SharedVolumeError(
            f"Shared volume size {gib} GiB out of bounds [{sc['min_gib']}, {sc['max_gib']}] for {storage_class}"
        )
    return sc, gib


def _validate_shared_volume_inputs(
    org_id: str, project_id: str, name: str, size_gib: int,
    storage_class: str, backup_group: str, namespace: str | None,
) -> tuple[dict, int, str]:
    if not SLUG_RE.fullmatch(str(org_id or "")) or not SLUG_RE.fullmatch(str(project_id or "")):
        raise SharedVolumeError(f"Invalid org_id or project_id ({org_id!r}, {project_id!r})")
    if not SLUG_RE.fullmatch(str(name or "")):
        raise SharedVolumeError(f"Invalid shared volume name {name!r}")
    if not SLUG_RE.fullmatch(str(backup_group or "")):
        raise SharedVolumeError(f"Invalid Longhorn backup_group label {backup_group!r}")
    sc, gib = _validate_shared_volume_size(storage_class, size_gib)
    expected_ns = f"tenant-{org_id}-{project_id}"
    ns = str(namespace).strip() if namespace else expected_ns
    if ns != expected_ns:
        raise SharedVolumeError(f"Shared volume namespace {ns!r} must match project namespace {expected_ns!r}")
    return sc, gib, ns


def render_shared_volume_claim(
    plane: cp.CloudControlPlane,
    *,
    org_id: str,
    project_id: str,
    name: str,
    size_gib: int,
    storage_class: str = "longhorn-rwx",
    backup_group: str = "default",
    namespace: str | None = None,
) -> dict:
    """Validate project volume_gib quota and render a ReadWriteMany PVC with backup labels."""
    sc, gib, ns = _validate_shared_volume_inputs(
        org_id, project_id, name, size_gib, storage_class, backup_group, namespace
    )

    quota = plane.get_quota(org_id, project_id)
    used_gib = int(quota["used"]["volume_gib"])
    limit_gib = int(quota["limits"]["volume_gib"])
    if used_gib + gib > limit_gib:
        raise cp.QuotaExceededError(
            f"Shared volume {gib} GiB exceeds project volume_gib quota ({used_gib}+{gib} > {limit_gib})"
        )

    labels = {
        "swirl.cloud/org": org_id,
        "swirl.cloud/project": project_id,
        "swirl.cloud/volume-mode": "shared-rwx",
        "swirl.cloud/backup-enabled": "true",
    }
    if sc["supports_longhorn_backup"]:
        labels[f"recurring-job-group.longhorn.io/{backup_group}"] = "enabled"

    pvc = {
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": name,
            "namespace": ns,
            "labels": labels,
            "annotations": {
                "swirl.cloud/object-storage-advisory": (
                    "Prefer S3 object storage (bucket claim) for new stateless workloads; "
                    "use RWX shared file volumes for multi-replica POSIX file uploads or legacy CMS media."
                ),
            },
        },
        "spec": {
            "accessModes": ["ReadWriteMany"],
            "storageClassName": storage_class,
            "resources": {"requests": {"storage": f"{gib}Gi"}},
        },
    }

    return {
        "pvc": pvc,
        "storageClass": storage_class,
        "protocol": sc["protocol"],
        "sizeGiB": gib,
        "quotaAfterGiB": used_gib + gib,
        "quotaLimitGiB": limit_gib,
        "advisory": pvc["metadata"]["annotations"]["swirl.cloud/object-storage-advisory"],
    }
