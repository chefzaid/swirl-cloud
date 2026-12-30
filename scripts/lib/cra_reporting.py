#!/usr/bin/env python3
"""EU Cyber Resilience Act (CRA, Reg. EU 2024/2847 Art. 14) ENISA & bilingual EN/FR customer notice generator (TODO §43)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

ALLOWED_EVENT_TYPES = frozenset({"actively-exploited-vulnerability", "severe-incident"})


class CraReportError(ValueError):
    """Raised when CRA report parameters are incomplete or invalid."""


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def compute_cra_deadlines(
    *,
    event_type: str,
    aware_at: datetime,
    fix_available_at: datetime | None = None,
) -> dict:
    """Calculate statutory CRA Art. 14 deadlines for ENISA Single Reporting Platform submissions."""
    if event_type not in ALLOWED_EVENT_TYPES:
        raise CraReportError(f"Unsupported event_type {event_type!r}; choose from {sorted(ALLOWED_EVENT_TYPES)}")

    early_24h = aware_at + timedelta(hours=24)
    notif_72h = aware_at + timedelta(hours=72)
    if event_type == "actively-exploited-vulnerability":
        final_due = (fix_available_at + timedelta(days=14)) if fix_available_at else None
        final_rule = "14 days after corrective measure/fix becomes available (CRA Art. 14(2)(c))"
    else:
        final_due = aware_at + timedelta(days=30)
        final_rule = "1 month after initial notification (CRA Art. 14(4)(c))"

    return {
        "eventType": event_type,
        "awareAt": _iso(aware_at),
        "earlyWarning24hDue": _iso(early_24h),
        "notification72hDue": _iso(notif_72h),
        "finalReportDue": _iso(final_due) if final_due else None,
        "finalReportRule": final_rule,
    }


_NOTICE_LOCALE = {
    "en": {
        "title": "Security Advisory",
        "classification": "Classification:",
        "affected": "Affected versions:",
        "cves": "CVEs:",
        "status": "Status:",
        "fixed": "Fixed in version: {ver}",
        "pending": "Corrective update in preparation.",
        "summary_hdr": "Summary",
        "action_hdr": "Recommended Customer Action",
    },
    "fr": {
        "title": "Avis de sécurité",
        "classification": "Classification :",
        "affected": "Versions concernées :",
        "cves": "CVE :",
        "status": "Statut :",
        "fixed": "Corrigé dans la version : {ver}",
        "pending": "Correctif en cours de préparation.",
        "summary_hdr": "Résumé",
        "action_hdr": "Action recommandée pour les clients",
    },
    "de": {
        "title": "Sicherheitshinweis",
        "classification": "Klassifizierung:",
        "affected": "Betroffene Versionen:",
        "cves": "CVEs:",
        "status": "Status:",
        "fixed": "Behoben in Version: {ver}",
        "pending": "Korrekturupdate in Vorbereitung.",
        "summary_hdr": "Zusammenfassung",
        "action_hdr": "Empfohlene Maßnahme für Kunden",
    },
}


def _render_customer_notice(
    lang: str,
    *,
    product_name: str,
    incident_id: str,
    event_type: str,
    ver_str: str,
    cve_str: str,
    fixed_version: str | None,
    summary: str,
    mitigation: str,
) -> str:
    loc = _NOTICE_LOCALE[lang]
    fix_line = loc["fixed"].format(ver=fixed_version) if fixed_version else loc["pending"]
    return (
        f"# {loc['title']} — {product_name} ({incident_id})\n\n"
        f"- **{loc['classification']}** {event_type}\n"
        f"- **{loc['affected']}** {ver_str}\n"
        f"- **{loc['cves']}** {cve_str}\n"
        f"- **{loc['status']}** {fix_line}\n\n"
        f"## {loc['summary_hdr']}\n{summary}\n\n"
        f"## {loc['action_hdr']}\n{mitigation}\n"
    )


def generate_cra_package(
    *,
    incident_id: str,
    event_type: str,
    product_name: str,
    affected_versions: list[str],
    cve_ids: list[str],
    summary_en: str,
    summary_fr: str,
    mitigation_en: str,
    mitigation_fr: str,
    reporter_name: str,
    deputy_name: str,
    aware_at: datetime,
    submitted_at: datetime,
    fix_available_at: datetime | None = None,
    fixed_version: str | None = None,
    summary_de: str | None = None,
    mitigation_de: str | None = None,
) -> dict:
    """Produce ENISA SRP JSON draft and EN/FR (and optional DE) customer notices with deadline checks."""
    if not reporter_name.strip() or not deputy_name.strip():
        raise CraReportError("CRA reporting requires both a named primary reporter and a deputy")
    if reporter_name.strip().lower() == deputy_name.strip().lower():
        raise CraReportError("Deputy reporter must be a distinct person from primary reporter")
    if not affected_versions:
        raise CraReportError("affected_versions must list at least one affected product version")

    deadlines = compute_cra_deadlines(
        event_type=event_type, aware_at=aware_at, fix_available_at=fix_available_at
    )
    common = {
        "product_name": product_name,
        "incident_id": incident_id,
        "event_type": event_type,
        "ver_str": ", ".join(affected_versions),
        "cve_str": ", ".join(cve_ids) if cve_ids else "N/A",
        "fixed_version": fixed_version,
    }
    package = {
        "schemaVersion": 1,
        "regulation": "EU 2024/2847 (Cyber Resilience Act Art. 14)",
        "incidentId": incident_id,
        "product": product_name,
        "affectedVersions": affected_versions,
        "fixedVersion": fixed_version,
        "cveIds": cve_ids,
        "reporter": reporter_name.strip(),
        "deputy": deputy_name.strip(),
        "deadlines": deadlines,
        "submittedAt": _iso(submitted_at),
        "within24hEarlyWarning": submitted_at <= (aware_at + timedelta(hours=24)),
        "within72hNotification": submitted_at <= (aware_at + timedelta(hours=72)),
        "customerNoticeEn": _render_customer_notice("en", summary=summary_en, mitigation=mitigation_en, **common),
        "customerNoticeFr": _render_customer_notice("fr", summary=summary_fr, mitigation=mitigation_fr, **common),
    }
    if summary_de is not None or mitigation_de is not None:
        package["customerNoticeDe"] = _render_customer_notice(
            "de", summary=summary_de or summary_en, mitigation=mitigation_de or mitigation_en, **common
        )
    return package
