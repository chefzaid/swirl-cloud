#!/usr/bin/env python3
"""EU Data Act (Reg. EU 2023/2854 Art. 25-30) switching terms validator & exit manifest generator (TODO §43, §42)."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import hashlib
import json

DATA_ACT_ZERO_FEE_DATE = date(2027, 1, 12)

EXPORTABLE_DATA_CLASSES = (
    {"id": "postgresql-databases", "format": "pg_dump custom + SQL", "openStandard": True},
    {"id": "longhorn-block-volumes", "format": "raw/qcow2 encrypted snapshot", "openStandard": True},
    {"id": "s3-object-buckets", "format": "S3 API / rclone tar", "openStandard": True},
    {"id": "gitlab-repositories", "format": "git bundle + issue/MR JSON", "openStandard": True},
    {"id": "keycloak-identities", "format": "Keycloak realm JSON (password hashes excluded unless requested)", "openStandard": True},
    {"id": "opentofu-infrastructure", "format": "OpenTofu HCL (.tf)", "openStandard": True},
    {"id": "compliance-audit-evidence", "format": "OSCAL JSON + hash-chained audit seal MANIFEST", "openStandard": True},
)


class DataActViolationError(ValueError):
    """Raised when contract switching terms violate EU Data Act statutory ceilings."""


def validate_and_render_switching_schedule(
    *,
    org_id: str,
    notice_days: int = 30,
    transition_days: int = 30,
    extended_transition_reason: str | None = None,
    post_exit_retrieval_days: int = 30,
    switching_fee_eur: float = 0.0,
    egress_fee_eur: float = 0.0,
    effective_date: date,
    data_jurisdiction: str = "EU (France / Germany)",
    third_country_access_safeguards: str = (
        "All platform infrastructure, backups, and KMS keys operate under EU jurisdiction. "
        "Non-EU government access requests are challenged under GDPR Art. 48 and Data Act Art. 32; "
        "customers using HYOK (scripts/lib/cloud_hyok.py) retain sole cryptographic custody."
    ),
) -> dict:
    """Validate statutory Data Act ceilings and render a signed-ready switching & exit manifest."""
    if notice_days <= 0 or notice_days > 60:
        raise DataActViolationError(f"Data Act Art. 25(2)(d): maximum notice period is 2 months (60d), got {notice_days}d")
    if transition_days < 30:
        raise DataActViolationError(f"Data Act Art. 25(2)(a): minimum transition period is 30d, got {transition_days}d")
    if transition_days > 30:
        if transition_days > 210:
            raise DataActViolationError("Data Act Art. 25(4): extended transition may not exceed 7 months (210d)")
        if not extended_transition_reason or not extended_transition_reason.strip():
            raise DataActViolationError("Transition >30d requires explicit technical justification (Data Act Art. 25(4))")
    if post_exit_retrieval_days < 30:
        raise DataActViolationError(
            f"Data Act Art. 25(2)(g): post-transition retrieval window must be >= 30d, got {post_exit_retrieval_days}d"
        )
    if switching_fee_eur < 0 or egress_fee_eur < 0:
        raise DataActViolationError("Fees cannot be negative")
    if effective_date >= DATA_ACT_ZERO_FEE_DATE and (switching_fee_eur > 0 or egress_fee_eur > 0):
        raise DataActViolationError(
            f"Data Act Art. 29: switching and data egress charges are banned from {DATA_ACT_ZERO_FEE_DATE.isoformat()} (EUR 0.00 required)"
        )

    notice_start = datetime(effective_date.year, effective_date.month, effective_date.day, tzinfo=timezone.utc)
    transition_end = notice_start + timedelta(days=notice_days + transition_days)
    erasure_after = transition_end + timedelta(days=post_exit_retrieval_days)

    doc = {
        "schemaVersion": 1,
        "regulation": "Regulation (EU) 2023/2854 (EU Data Act Art. 25-30)",
        "org_id": org_id,
        "effectiveDate": effective_date.isoformat(),
        "noticeDays": int(notice_days),
        "transitionDays": int(transition_days),
        "extendedTransitionReason": extended_transition_reason,
        "postExitRetrievalDays": int(post_exit_retrieval_days),
        "transitionCompletesBy": transition_end.date().isoformat(),
        "cryptographicErasureDate": erasure_after.date().isoformat(),
        "switchingFeeEur": round(float(switching_fee_eur), 2),
        "egressFeeEur": round(float(egress_fee_eur), 2),
        "zeroSwitchingChargesGuaranteed": switching_fee_eur == 0.0 and egress_fee_eur == 0.0,
        "article28JurisdictionStatement": {
            "jurisdiction": data_jurisdiction,
            "thirdCountryAccessSafeguards": third_country_access_safeguards,
        },
        "exportableDataInventory": list(EXPORTABLE_DATA_CLASSES),
    }
    doc["manifestSha256"] = hashlib.sha256(
        json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return doc
