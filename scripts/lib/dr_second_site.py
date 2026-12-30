#!/usr/bin/env python3
"""Cross-offer Second-Site DR Coordinator (self-hosted <-> hosted-cloud) with
customer-held backup keys, RPO/RTO checks, and quarterly isolated drill evidence (TODO §61).
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import math
import pathlib
import re
import sys

LIB_DIR = pathlib.Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import cloud_hyok as hyok  # noqa: E402
import cloud_validation as cv  # noqa: E402

ALLOWED_TOPOLOGIES = frozenset({
    ("self-hosted", "hosted-cloud"),
    ("hosted-cloud", "self-hosted"),
})


class DrPolicyError(ValueError):
    """Raised when a DR pairing or drill violates RPO, RTO, or topology policy."""


def create_dr_pairing(
    *,
    org_id: str,
    primary_offer: str,
    standby_offer: str,
    primary_site: str,
    standby_site: str,
    target_rpo_seconds: int = 3600,
    target_rto_seconds: int = 1800,
    quarterly_drill_max_days: int = 92,
) -> dict:
    """Validate and declare a cross-offer primary <-> standby DR relationship."""
    if not str(org_id or "").strip() or not str(primary_site or "").strip() or not str(standby_site or "").strip():
        raise DrPolicyError("org_id, primary_site, and standby_site must be non-empty")
    if (primary_offer, standby_offer) not in ALLOWED_TOPOLOGIES:
        raise DrPolicyError(
            f"DR topology ({primary_offer!r} -> {standby_offer!r}) must pair self-hosted with hosted-cloud"
        )
    if primary_site == standby_site:
        raise DrPolicyError("Primary and standby sites must be distinct locations")
    if (
        isinstance(target_rpo_seconds, bool)
        or isinstance(target_rto_seconds, bool)
        or isinstance(quarterly_drill_max_days, bool)
        or int(target_rpo_seconds) < 60
        or int(target_rto_seconds) < 60
        or int(quarterly_drill_max_days) < 1
    ):
        raise DrPolicyError("target_rpo_seconds and target_rto_seconds must be >= 60 and quarterly_drill_max_days >= 1")

    return {
        "org_id": org_id,
        "primary_offer": primary_offer,
        "standby_offer": standby_offer,
        "primary_site": primary_site,
        "standby_site": standby_site,
        "target_rpo_seconds": int(target_rpo_seconds),
        "target_rto_seconds": int(target_rto_seconds),
        "quarterly_drill_max_days": int(quarterly_drill_max_days),
        "customer_held_backup_key": True,
    }


_SANDBOX_NS_RE = cv.DNS_LABEL_RE
_PROTECTED_NAMESPACES = frozenset({
    "prod", "infra", "apps", "corp", "default",
    "kube-system", "kube-public", "kube-node-lease",
    "longhorn-system", "host-agents", "cert-manager", "external-secrets",
})


def run_isolated_dr_drill(
    pairing: dict,
    *,
    hyok_mgr: hyok.HyokEnvelopeManager,
    encrypted_backup_envelope: dict,
    expected_payload_sha256: str,
    backup_created_at: datetime,
    drill_started_at: datetime,
    measured_rto_seconds: float,
    sandbox_namespace: str = "dr-drill-sandbox",
) -> dict:
    """Execute an isolated quarterly standby drill without touching production DNS or workloads."""
    ns_clean = str(sandbox_namespace or "").strip().lower()
    if not _SANDBOX_NS_RE.fullmatch(ns_clean) or ns_clean in _PROTECTED_NAMESPACES:
        raise DrPolicyError(f"DR drill must run in a valid isolated sandbox namespace, refusing {sandbox_namespace!r}")
    if (
        isinstance(measured_rto_seconds, bool)
        or not math.isfinite(float(measured_rto_seconds))
        or float(measured_rto_seconds) < 0.0
    ):
        raise DrPolicyError(f"measured_rto_seconds must be a finite non-negative number, got {measured_rto_seconds!r}")
    if not re.fullmatch(r"[0-9a-f]{64}", str(expected_payload_sha256 or "")):
        raise DrPolicyError("expected_payload_sha256 must be a 64-char lowercase hex SHA-256 digest")

    raw_age = (drill_started_at - backup_created_at).total_seconds()
    if raw_age < 0.0:
        raise DrPolicyError("backup_created_at cannot be later than drill_started_at")
    backup_age_seconds = raw_age
    rpo_met = backup_age_seconds <= pairing["target_rpo_seconds"]
    rto_met = float(measured_rto_seconds) <= pairing["target_rto_seconds"]

    # Standby host decrypts ONLY with customer-authorized key; fails if key withdrawn
    recovered_bytes = hyok_mgr.decrypt_asset(encrypted_backup_envelope, use_memory_cache=False)
    actual_sha = hashlib.sha256(recovered_bytes).hexdigest()
    integrity_ok = hmac.compare_digest(actual_sha, str(expected_payload_sha256))

    passed = bool(rpo_met and rto_met and integrity_ok)
    record = {
        "schemaVersion": 1,
        "recordType": "dr-drill-record-v1",
        "org_id": pairing["org_id"],
        "primary_offer": pairing["primary_offer"],
        "standby_offer": pairing["standby_offer"],
        "primary_site": pairing["primary_site"],
        "standby_site": pairing["standby_site"],
        "sandbox_namespace": ns_clean,
        "production_dns_untouched": True,
        "drill_started_at": drill_started_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "backup_age_seconds": round(backup_age_seconds, 2),
        "target_rpo_seconds": pairing["target_rpo_seconds"],
        "rpo_met": rpo_met,
        "measured_rto_seconds": round(float(measured_rto_seconds), 2),
        "target_rto_seconds": pairing["target_rto_seconds"],
        "rto_met": rto_met,
        "integrity_verified": integrity_ok,
        "recovered_payload_sha256": actual_sha,
        "passed": passed,
    }
    record["evidence_sha256"] = hashlib.sha256(
        json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return record
