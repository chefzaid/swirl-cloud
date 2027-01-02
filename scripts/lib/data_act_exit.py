#!/usr/bin/env python3
"""EU Data Act (Reg. EU 2023/2854 Art. 25-30) switching terms validator & exit manifest generator (TODO §43, §42)."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import gzip
import hashlib
import io
import json

from cloud_validation import sha256_canonical_json
import math
import tarfile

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


def _validate_switching_fees(switching_fee_eur: float, egress_fee_eur: float, effective_date: date) -> None:
    for field_name, raw_fee in (("switching_fee_eur", switching_fee_eur), ("egress_fee_eur", egress_fee_eur)):
        if isinstance(raw_fee, bool) or not math.isfinite(float(raw_fee)):
            raise DataActViolationError(f"{field_name} must be a finite non-negative number")
    if switching_fee_eur < 0 or egress_fee_eur < 0:
        raise DataActViolationError("Fees cannot be negative")
    if effective_date >= DATA_ACT_ZERO_FEE_DATE and (switching_fee_eur > 0 or egress_fee_eur > 0):
        raise DataActViolationError(
            f"Data Act Art. 29: switching and data egress charges are banned from {DATA_ACT_ZERO_FEE_DATE.isoformat()} (EUR 0.00 required)"
        )


def _validate_transition_days(transition_days: int, extended_transition_reason: str | None) -> None:
    if transition_days < 30:
        raise DataActViolationError(f"Data Act Art. 25(2)(a): minimum transition period is 30d, got {transition_days}d")
    if transition_days > 30:
        if transition_days > 210:
            raise DataActViolationError("Data Act Art. 25(4): extended transition may not exceed 7 months (210d)")
        if not extended_transition_reason or not extended_transition_reason.strip():
            raise DataActViolationError("Transition >30d requires explicit technical justification (Data Act Art. 25(4))")


def _validate_switching_terms(
    notice_days: int,
    transition_days: int,
    extended_transition_reason: str | None,
    post_exit_retrieval_days: int,
    switching_fee_eur: float,
    egress_fee_eur: float,
    effective_date: date,
) -> None:
    for field_name, raw_val in (
        ("notice_days", notice_days),
        ("transition_days", transition_days),
        ("post_exit_retrieval_days", post_exit_retrieval_days),
    ):
        if isinstance(raw_val, bool):
            raise DataActViolationError(f"{field_name} must be an integer, not boolean")
    if notice_days <= 0 or notice_days > 60:
        raise DataActViolationError(f"Data Act Art. 25(2)(d): maximum notice period is 2 months (60d), got {notice_days}d")
    _validate_transition_days(transition_days, extended_transition_reason)
    if post_exit_retrieval_days < 30:
        raise DataActViolationError(
            f"Data Act Art. 25(2)(g): post-transition retrieval window must be >= 30d, got {post_exit_retrieval_days}d"
        )
    _validate_switching_fees(switching_fee_eur, egress_fee_eur, effective_date)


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
    _validate_switching_terms(
        notice_days, transition_days, extended_transition_reason,
        post_exit_retrieval_days, switching_fee_eur, egress_fee_eur, effective_date,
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
        "zeroSwitchingChargesGuaranteed": abs(float(switching_fee_eur)) <= 1e-9 and abs(float(egress_fee_eur)) <= 1e-9,
        "article28JurisdictionStatement": {
            "jurisdiction": data_jurisdiction,
            "thirdCountryAccessSafeguards": third_country_access_safeguards,
        },
        "exportableDataInventory": list(EXPORTABLE_DATA_CLASSES),
    }
    doc["manifestSha256"] = sha256_canonical_json(doc)
    return doc


def build_org_exit_tarball(
    *,
    org_id: str,
    schedule: dict,
    projects: list[str],
    resources: list[dict],
    opentofu_hcl: str = "",
    manifests_yaml: str = "",
    quotas: dict | None = None,
    rate_card: dict | None = None,
    audit_events: list[dict] | None = None,
) -> tuple[bytes, dict]:
    """Build a deterministic, SHA-256-sealed .tar.gz EU Data Act portability archive.

    Contains only portable, open-standard artifacts (JSON, OpenTofu HCL,
    Kubernetes/Cozystack YAML, SHA256SUMS, MANIFEST.json) with zero secret
    values or credential hashes.
    """
    safe_org = "".join(c if (c.isalnum() or c in "-_") else "-" for c in str(org_id or "org")).strip("-") or "org"
    root_dir = f"swirl-exit-{safe_org}"

    state_payload = {
        "schemaVersion": 1,
        "org_id": org_id,
        "projects": sorted(set(projects)),
        "resourceCount": len(resources),
        "resources": resources,
        "quotas": quotas or {},
        "rateCard": rate_card or {},
        "auditEventCount": len(audit_events or []),
        "auditEvents": audit_events or [],
    }

    files: dict[str, bytes] = {
        "switching-schedule.json": (json.dumps(schedule, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "control-plane-state.json": (json.dumps(state_payload, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "infrastructure.tf": (opentofu_hcl.rstrip() + "\n").encode("utf-8") if opentofu_hcl.strip() else b"# No provisioned resources in this organization\n",
        "manifests.yaml": (manifests_yaml.rstrip() + "\n").encode("utf-8") if manifests_yaml.strip() else b"# No declarative manifests in this organization\n",
    }

    checksums = {name: hashlib.sha256(data).hexdigest() for name, data in sorted(files.items())}
    sums_txt = "".join(f"{digest}  {name}\n" for name, digest in sorted(checksums.items())).encode("utf-8")
    files["SHA256SUMS"] = sums_txt

    manifest = {
        "schemaVersion": 1,
        "regulation": "Regulation (EU) 2023/2854 (EU Data Act Art. 25-30)",
        "org_id": org_id,
        "effectiveDate": schedule.get("effectiveDate"),
        "zeroSwitchingChargesGuaranteed": bool(schedule.get("zeroSwitchingChargesGuaranteed")),
        "resourceCount": len(resources),
        "files": checksums,
        "verifyCommand": "sha256sum -c SHA256SUMS",
    }
    manifest["bundleSha256"] = sha256_canonical_json(manifest)
    files["MANIFEST.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")

    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, compresslevel=6, mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as tf:
        for rel_name in sorted(files):
            raw = files[rel_name]
            info = tarfile.TarInfo(name=f"{root_dir}/{rel_name}")
            info.size = len(raw)
            info.mtime = 0
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            tf.addfile(info, io.BytesIO(raw))
    return buf.getvalue(), manifest
