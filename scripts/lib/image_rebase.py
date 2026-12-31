#!/usr/bin/env python3
"""OCI base-image rebase-without-rebuild planner & vulnerability closure tracker (TODO §56, §36)."""

from __future__ import annotations

import hashlib
import json
import re

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")


class ImageRebaseError(ValueError):
    """Raised when an OCI image cannot be safely rebased onto a new base image."""


def _validate_rebase_manifests(app_name: str, current_manifest: dict, new_base_manifest: dict) -> tuple[str, list, list, str, str]:
    old_stack = str(current_manifest.get("stackId") or "")
    new_stack = str(new_base_manifest.get("stackId") or "")
    if not old_stack or old_stack != new_stack:
        raise ImageRebaseError(
            f"ABI stack mismatch: cannot rebase {app_name!r} from {old_stack!r} onto {new_stack!r}"
        )
    old_base_layers = list(current_manifest.get("baseLayers") or [])
    app_layers = list(current_manifest.get("appLayers") or [])
    new_base_layers = list(new_base_manifest.get("layers") or [])
    if not old_base_layers or not app_layers or not new_base_layers:
        raise ImageRebaseError("Manifests must specify non-empty baseLayers, appLayers, and new base layers")
    old_base_digest = str(current_manifest.get("baseDigest") or "")
    new_base_digest = str(new_base_manifest.get("digest") or "")
    if not _DIGEST_RE.fullmatch(old_base_digest) or not _DIGEST_RE.fullmatch(new_base_digest):
        raise ImageRebaseError("Both old and new base digests must be valid 64-hex sha256:... references")
    return new_stack, app_layers, new_base_layers, old_base_digest, new_base_digest


def plan_oci_rebase(
    *,
    app_name: str,
    app_image_ref: str,
    current_manifest: dict,
    new_base_manifest: dict,
    old_cves: list[dict] | None = None,
    new_cves: list[dict] | None = None,
    target_env: str = "int",
) -> dict:
    """Swap base OCI layers onto a patched base image without rebuilding application layers."""
    new_stack, app_layers, new_base_layers, old_base_digest, new_base_digest = _validate_rebase_manifests(
        app_name, current_manifest, new_base_manifest
    )

    rebased_layers = new_base_layers + app_layers
    rebased_manifest = {
        "schemaVersion": 2,
        "stackId": new_stack,
        "baseDigest": new_base_digest,
        "layers": rebased_layers,
    }
    rebased_digest = "sha256:" + hashlib.sha256(
        json.dumps(rebased_manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    repo = app_image_ref.split("@")[0]
    if ":" in repo.rsplit("/", 1)[-1]:
        repo = repo.rsplit(":", 1)[0]
    rebased_ref = f"{repo}@{rebased_digest}"

    old_ids = {c["id"]: c.get("severity", "UNKNOWN").upper() for c in (old_cves or [])}
    new_ids = {c["id"]: c.get("severity", "UNKNOWN").upper() for c in (new_cves or [])}
    closed_ids = sorted(set(old_ids) - set(new_ids))
    closed_by_sev: dict[str, int] = {}
    for cid in closed_ids:
        sev = old_ids[cid]
        closed_by_sev[sev] = closed_by_sev.get(sev, 0) + 1

    return {
        "app": app_name,
        "targetEnv": target_env,
        "sourceRebuildRequired": False,
        "stackId": new_stack,
        "oldBaseDigest": old_base_digest,
        "newBaseDigest": new_base_digest,
        "preservedAppLayers": app_layers,
        "rebasedImageRef": rebased_ref,
        "rebasedDigest": rebased_digest,
        "craneCommand": (
            f"crane rebase {app_image_ref} "
            f"--old_base={current_manifest.get('baseRepo', 'registry.eu.internal/base')}@{old_base_digest} "
            f"--new_base={new_base_manifest.get('repo', 'registry.eu.internal/base')}@{new_base_digest} "
            f"--tag={repo}:rebased-{new_base_digest[7:19]}"
        ),
        "vulnerabilitiesClosed": {
            "total": len(closed_ids),
            "ids": closed_ids,
            "bySeverity": closed_by_sev,
        },
        "rebasedManifest": rebased_manifest,
    }
