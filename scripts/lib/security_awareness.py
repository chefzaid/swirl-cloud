#!/usr/bin/env python3
"""Security awareness & authorized phishing exercise tracker for NIS2 Art. 21(2)(g) (TODO §36).

Enforces written employer authorization and prior staff notice before any campaign
starts, tracks strictly anonymized aggregate click/report/training rates (refusing
per-person PII/shaming exports), and renders Prometheus metrics + NIS2 evidence.
"""

from __future__ import annotations

from datetime import datetime
import re
from urllib.parse import urlparse

import cloud_validation as cv

CAMPAIGN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}\Z")
FORBIDDEN_PII_KEYS = frozenset(
    {
        "email",
        "emails",
        "username",
        "usernames",
        "employee_name",
        "employee_id",
        "clicked_users",
        "failed_users",
        "shame_list",
        "recipients",
    }
)


class SecurityAwarenessError(ValueError):
    pass


def _parse_iso(ts: str, label: str) -> datetime:
    return cv.parse_iso_utc(ts, label=label, error_cls=SecurityAwarenessError, to_utc=True)


def _assert_no_pii_keys(payload: object) -> None:
    if isinstance(payload, dict):
        for key, value in payload.items():
            if str(key).lower() in FORBIDDEN_PII_KEYS:
                raise SecurityAwarenessError(
                    f"Refusing individual-level field {key!r}: campaigns track anonymized aggregates only"
                )
            _assert_no_pii_keys(value)
    elif isinstance(payload, (list, tuple)):
        for item in payload:
            _assert_no_pii_keys(item)


def _validate_training_url(training_module_url: str) -> str:
    clean_url = str(training_module_url or "").strip()
    parsed_url = urlparse(clean_url)
    if (
        parsed_url.scheme != "https"
        or not parsed_url.hostname
        or parsed_url.username is not None
        or parsed_url.password is not None
        or any(ch.isspace() or ord(ch) < 32 for ch in clean_url)
    ):
        raise SecurityAwarenessError("A valid credential-free HTTPS training_module_url is required per campaign")
    return clean_url


def _validate_campaign_schedule(authorized_at: str, staff_notice_sent_at: str, scheduled_start_at: str) -> tuple[datetime, datetime, datetime]:
    auth_dt = _parse_iso(authorized_at, "authorized_at")
    notice_dt = _parse_iso(staff_notice_sent_at, "staff_notice_sent_at")
    start_dt = _parse_iso(scheduled_start_at, "scheduled_start_at")
    if auth_dt > start_dt:
        raise SecurityAwarenessError("Employer authorization must precede scheduled_start_at")
    if notice_dt >= start_dt:
        raise SecurityAwarenessError("Prior staff notice must be sent strictly before scheduled_start_at")
    return auth_dt, notice_dt, start_dt


def authorize_campaign(
    *,
    campaign_id: str,
    title: str,
    training_module_url: str,
    employer_authorization_ref: str,
    authorized_by: str,
    authorized_at: str,
    staff_notice_sent_at: str,
    scheduled_start_at: str,
    target_group: str = "all-staff",
    extra: dict | None = None,
) -> dict:
    """Validate employer authorization and prior staff notice before starting a campaign."""
    if not isinstance(campaign_id, str) or not CAMPAIGN_ID_RE.fullmatch(campaign_id):
        raise SecurityAwarenessError(f"Invalid campaign_id {campaign_id!r}")
    if not title or not title.strip():
        raise SecurityAwarenessError("Campaign title is required")
    clean_url = _validate_training_url(training_module_url)
    if not employer_authorization_ref or not employer_authorization_ref.strip():
        raise SecurityAwarenessError("Written employer_authorization_ref is mandatory before campaign start")
    if not authorized_by or not authorized_by.strip():
        raise SecurityAwarenessError("authorized_by sign-off is required")

    if extra:
        _assert_no_pii_keys(extra)

    auth_dt, notice_dt, start_dt = _validate_campaign_schedule(
        authorized_at, staff_notice_sent_at, scheduled_start_at
    )

    return {
        "campaign_id": campaign_id,
        "title": title.strip(),
        "target_group": target_group,
        "training_module_url": clean_url,
        "employer_authorization_ref": employer_authorization_ref.strip(),
        "authorized_by": authorized_by.strip(),
        "authorized_at": auth_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "staff_notice_sent_at": notice_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scheduled_start_at": start_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": "authorized",
        "nis2_control": "NIS2 Art. 21(2)(g)",
    }


def _validate_campaign_counts(
    sent_count: int, clicked_count: int, reported_count: int, training_completed_count: int,
) -> None:
    for label, val in (
        ("sent_count", sent_count),
        ("clicked_count", clicked_count),
        ("reported_count", reported_count),
        ("training_completed_count", training_completed_count),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise SecurityAwarenessError(f"{label} must be a non-negative integer")
    if sent_count == 0:
        raise SecurityAwarenessError("sent_count must be > 0 for a completed campaign")
    for label, val in (
        ("clicked_count", clicked_count),
        ("reported_count", reported_count),
        ("training_completed_count", training_completed_count),
    ):
        if val > sent_count:
            raise SecurityAwarenessError(f"{label} cannot exceed sent_count")


def record_campaign_metrics(
    campaign: dict,
    *,
    sent_count: int,
    clicked_count: int,
    reported_count: int,
    training_completed_count: int,
    extra: dict | None = None,
) -> dict:
    """Attach strictly anonymized aggregate results to an authorized campaign."""
    if campaign.get("status") not in ("authorized", "completed"):
        raise SecurityAwarenessError("Campaign must be authorized before recording metrics")
    if extra:
        _assert_no_pii_keys(extra)
    _validate_campaign_counts(sent_count, clicked_count, reported_count, training_completed_count)

    result = dict(campaign)
    result["status"] = "completed"
    result["metrics"] = {
        "sent_count": sent_count,
        "clicked_count": clicked_count,
        "reported_count": reported_count,
        "training_completed_count": training_completed_count,
        "click_rate": round(clicked_count / sent_count, 4),
        "report_rate": round(reported_count / sent_count, 4),
        "training_completion_rate": round(training_completed_count / sent_count, 4),
    }
    return result


def build_nis2_evidence_summary(campaigns: list[dict]) -> dict:
    """Summarize completed campaigns for the Platform Report and NIS2 Art. 21(2)(g)."""
    completed = [c for c in campaigns if c.get("status") == "completed" and "metrics" in c]
    total_sent = sum(c["metrics"]["sent_count"] for c in completed)
    total_clicked = sum(c["metrics"]["clicked_count"] for c in completed)
    total_reported = sum(c["metrics"]["reported_count"] for c in completed)
    total_trained = sum(c["metrics"]["training_completed_count"] for c in completed)

    return {
        "framework_article": "NIS2 Art. 21(2)(g)",
        "anonymized_aggregates_only": True,
        "completed_campaigns": len(completed),
        "total_sent": total_sent,
        "aggregate_click_rate": round(total_clicked / total_sent, 4) if total_sent else 0.0,
        "aggregate_report_rate": round(total_reported / total_sent, 4) if total_sent else 0.0,
        "aggregate_training_completion_rate": round(total_trained / total_sent, 4) if total_sent else 0.0,
        "campaigns": [
            {
                "campaign_id": c["campaign_id"],
                "title": c["title"],
                "employer_authorization_ref": c["employer_authorization_ref"],
                "staff_notice_sent_at": c["staff_notice_sent_at"],
                "metrics": c["metrics"],
            }
            for c in completed
        ],
    }


def render_prometheus_metrics(campaigns: list[dict]) -> str:
    """Emit Prometheus text exposition format metrics for Compliance Evidence dashboards."""
    completed = [c for c in campaigns if c.get("status") == "completed" and "metrics" in c]
    lines = [
        "# HELP swirl_security_awareness_campaigns_total Completed authorized security awareness campaigns.",
        "# TYPE swirl_security_awareness_campaigns_total gauge",
        f"swirl_security_awareness_campaigns_total {len(completed)}",
        "# HELP swirl_security_awareness_click_ratio Aggregate click ratio per campaign.",
        "# TYPE swirl_security_awareness_click_ratio gauge",
        "# HELP swirl_security_awareness_report_ratio Aggregate phishing report ratio per campaign.",
        "# TYPE swirl_security_awareness_report_ratio gauge",
        "# HELP swirl_security_awareness_training_completion_ratio Aggregate training completion ratio per campaign.",
        "# TYPE swirl_security_awareness_training_completion_ratio gauge",
    ]
    for c in completed:
        cid = str(c["campaign_id"])
        if not CAMPAIGN_ID_RE.fullmatch(cid):
            raise SecurityAwarenessError(f"Invalid campaign_id {cid!r} for Prometheus exposition")
        m = c["metrics"]
        lines.append(f'swirl_security_awareness_click_ratio{{campaign="{cid}"}} {m["click_rate"]}')
        lines.append(f'swirl_security_awareness_report_ratio{{campaign="{cid}"}} {m["report_rate"]}')
        lines.append(
            f'swirl_security_awareness_training_completion_ratio{{campaign="{cid}"}} {m["training_completion_rate"]}'
        )
    return "\n".join(lines) + "\n"
