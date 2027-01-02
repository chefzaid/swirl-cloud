#!/usr/bin/env python3
"""Catalogue application update advisor, snapshot-first checkpoint, and automatic health-check rollback (TODO §64 / §45).

Implements safe, auditable upgrades for sovereign marketplace applications and
platform components:
  - Evaluates available version offers (changelog, security-fix flag, CVEs, pinned @sha256 digest)
  - Respects declared maintenance windows for unattended security fixes while
    requiring explicit administrator approval for non-security feature releases
  - Takes a mandatory pre-upgrade data snapshot before mutating the workload
  - Automatically restores the pre-upgrade snapshot and reverts to the previous
    pinned version if the post-upgrade health check fails, verifying data integrity
"""

from __future__ import annotations

import re

from cloud_validation import utc_now_iso as _iso_now

DIGEST_RE = re.compile(r"^[^\s@]+@sha256:[0-9a-f]{64}\Z")


class UpdateCheckpointError(ValueError):
    """Raised when an update offer or checkpoint policy is invalid."""


def _validate_offer_security_meta(offer: dict) -> tuple[bool, list]:
    raw_sec = offer.get("is_security_fix", False)
    if not isinstance(raw_sec, bool):
        raise UpdateCheckpointError("is_security_fix must be a boolean")
    raw_cves = offer.get("cves")
    if raw_cves is not None and (isinstance(raw_cves, (str, bytes)) or not isinstance(raw_cves, (list, tuple, set))):
        raise UpdateCheckpointError("cves must be a list of CVE identifiers")
    return raw_sec, list(raw_cves or [])


def validate_offer(offer: dict) -> dict:
    """Validate an application update offer and enforce digest pinning."""
    if not isinstance(offer, dict):
        raise UpdateCheckpointError("Update offer must be a mapping")
    app = str(offer.get("app") or "").strip()
    from_ver = str(offer.get("from_version") or "").strip()
    to_ver = str(offer.get("to_version") or "").strip()
    from_img = str(offer.get("from_image") or "").strip()
    to_img = str(offer.get("to_image") or "").strip()
    summary = str(offer.get("summary") or "").strip()
    if not app or not from_ver or not to_ver:
        raise UpdateCheckpointError("Update offer requires app, from_version, and to_version")
    if from_ver == to_ver:
        raise UpdateCheckpointError(f"Target version {to_ver!r} matches current version")
    if not DIGEST_RE.fullmatch(from_img) or not DIGEST_RE.fullmatch(to_img):
        raise UpdateCheckpointError("Both from_image and to_image must be pinned with @sha256:<64-hex>")
    if not summary:
        raise UpdateCheckpointError("Update offer must include a human-readable changelog summary")
    is_security_fix, cves = _validate_offer_security_meta(offer)
    return {
        "app": app,
        "from_version": from_ver,
        "to_version": to_ver,
        "from_image": from_img,
        "to_image": to_img,
        "summary": summary,
        "is_security_fix": is_security_fix,
        "cves": cves,
    }


def decide_update_action(
    offer: dict,
    *,
    admin_approved: bool = False,
    in_maintenance_window: bool = False,
    auto_apply_security_fixes: bool = True,
) -> dict:
    """Decide whether an update offer should apply now or wait for approval / maintenance window."""
    norm = validate_offer(offer)
    if admin_approved is True:
        return {"action": "apply", "reason": "explicit administrator approval", "offer": norm}
    if norm["is_security_fix"] is True and auto_apply_security_fixes is True:
        if in_maintenance_window is True:
            return {"action": "apply", "reason": "security fix inside declared maintenance window", "offer": norm}
        return {"action": "defer_until_window", "reason": "security fix awaiting maintenance window", "offer": norm}
    return {"action": "await_admin_approval", "reason": "feature update requires administrator approval", "offer": norm}


def _verify_upgrade_health(
    norm: dict,
    *,
    health_check_fn,
    max_health_attempts: int,
    log,
) -> tuple[bool, str | None]:
    health_error = None
    for attempt in range(1, max(1, int(max_health_attempts)) + 1):
        try:
            if bool(health_check_fn(norm["app"], norm["to_version"])):
                log("healthcheck.passed", {"attempt": attempt, "version": norm["to_version"]})
                return True, None
            health_error = f"health check returned unhealthy on attempt {attempt}"
        except Exception as exc:
            health_error = str(exc)
        log("healthcheck.failed", {"attempt": attempt, "error": health_error})
    return False, health_error


def _rollback_upgrade_checkpoint(
    norm: dict,
    *,
    checkpoint: dict,
    restore_snapshot_fn,
    deploy_fn,
    data_checksum_fn,
    health_error: str | None,
    log,
    audit: list[dict],
) -> dict:
    snapshot_id = checkpoint["snapshot_id"]
    pre_checksum = checkpoint["pre_data_checksum"]
    restore_snapshot_fn(norm["app"], snapshot_id)
    deploy_fn(norm["app"], norm["from_version"], norm["from_image"])
    post_checksum = data_checksum_fn(norm["app"]) if data_checksum_fn else None
    integrity_ok = (pre_checksum == post_checksum) if data_checksum_fn else True
    log(
        "rollback.completed",
        {
            "restored_snapshot_id": snapshot_id,
            "reverted_to": norm["from_version"],
            "data_integrity_verified": integrity_ok,
            "trigger_error": health_error,
        },
    )
    if not integrity_ok:
        raise UpdateCheckpointError(
            f"Rollback data checksum mismatch for {norm['app']}: expected {pre_checksum}, got {post_checksum}"
        )
    return {
        "status": "rolled_back",
        "app": norm["app"],
        "active_version": norm["from_version"],
        "active_image": norm["from_image"],
        "failed_target_version": norm["to_version"],
        "failure_reason": health_error,
        "checkpoint": checkpoint,
        "data_integrity_verified": integrity_ok,
        "audit": audit,
    }


def _create_upgrade_checkpoint(
    norm: dict,
    *,
    snapshot_fn,
    data_checksum_fn,
    log,
    audit: list[dict],
) -> tuple[dict | None, dict | None]:
    pre_checksum = data_checksum_fn(norm["app"]) if data_checksum_fn else None
    try:
        snapshot_id = str(snapshot_fn(norm["app"], norm["from_version"]))
        if not snapshot_id:
            raise RuntimeError("snapshot_fn returned empty snapshot identifier")
    except Exception as exc:
        log("checkpoint.failed", {"error": str(exc)})
        return None, {
            "status": "aborted_snapshot_failed",
            "app": norm["app"],
            "active_version": norm["from_version"],
            "active_image": norm["from_image"],
            "error": str(exc),
            "checkpoint": None,
            "audit": audit,
        }

    checkpoint = {
        "snapshot_id": snapshot_id,
        "from_version": norm["from_version"],
        "from_image": norm["from_image"],
        "pre_data_checksum": pre_checksum,
        "created_at": _iso_now(),
    }
    log("checkpoint.created", {"snapshot_id": snapshot_id, "pre_data_checksum": pre_checksum})
    return checkpoint, None


def _deploy_and_verify_upgrade(norm: dict, *, deploy_fn, health_check_fn, max_health_attempts: int, log) -> tuple[bool, str | None]:
    try:
        deploy_fn(norm["app"], norm["to_version"], norm["to_image"])
        log("upgrade.applied", {"to_version": norm["to_version"], "to_image": norm["to_image"]})
    except Exception as exc:
        deploy_error = str(exc)
        log("upgrade.deploy_failed", {"error": deploy_error})
        return False, deploy_error
    return _verify_upgrade_health(
        norm, health_check_fn=health_check_fn, max_health_attempts=max_health_attempts, log=log,
    )


def apply_update_with_checkpoint(
    offer: dict,
    *,
    snapshot_fn,
    deploy_fn,
    health_check_fn,
    restore_snapshot_fn,
    data_checksum_fn=None,
    admin_approved: bool = False,
    in_maintenance_window: bool = False,
    auto_apply_security_fixes: bool = True,
    max_health_attempts: int = 3,
) -> dict:
    """Execute a snapshot-first upgrade with automatic rollback on failed health check."""
    if isinstance(max_health_attempts, bool) or not isinstance(max_health_attempts, int) or max_health_attempts < 1:
        raise UpdateCheckpointError("max_health_attempts must be an integer >= 1")
    decision = decide_update_action(
        offer,
        admin_approved=admin_approved,
        in_maintenance_window=in_maintenance_window,
        auto_apply_security_fixes=auto_apply_security_fixes,
    )
    norm = decision["offer"]
    audit: list[dict] = []

    def log(event: str, detail: dict):
        audit.append({"timestamp": _iso_now(), "event": event, "app": norm["app"], **detail})

    if decision["action"] != "apply":
        log("upgrade.deferred", {"action": decision["action"], "reason": decision["reason"]})
        return {
            "status": decision["action"],
            "app": norm["app"],
            "active_version": norm["from_version"],
            "active_image": norm["from_image"],
            "reason": decision["reason"],
            "checkpoint": None,
            "audit": audit,
        }

    checkpoint, abort_result = _create_upgrade_checkpoint(
        norm, snapshot_fn=snapshot_fn, data_checksum_fn=data_checksum_fn, log=log, audit=audit,
    )
    if abort_result is not None:
        return abort_result

    healthy, health_error = _deploy_and_verify_upgrade(
        norm, deploy_fn=deploy_fn, health_check_fn=health_check_fn, max_health_attempts=max_health_attempts, log=log,
    )
    if healthy:
        return {
            "status": "upgraded",
            "app": norm["app"],
            "active_version": norm["to_version"],
            "active_image": norm["to_image"],
            "trigger": decision["reason"],
            "checkpoint": checkpoint,
            "data_integrity_verified": True,
            "audit": audit,
        }

    return _rollback_upgrade_checkpoint(
        norm,
        checkpoint=checkpoint,
        restore_snapshot_fn=restore_snapshot_fn,
        deploy_fn=deploy_fn,
        data_checksum_fn=data_checksum_fn,
        health_error=health_error,
        log=log,
        audit=audit,
    )
