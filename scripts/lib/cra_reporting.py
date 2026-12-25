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
    early_on_time = submitted_at <= (aware_at + timedelta(hours=24))
    notif_on_time = submitted_at <= (aware_at + timedelta(hours=72))

    cve_str = ", ".join(cve_ids) if cve_ids else "N/A"
    ver_str = ", ".join(affected_versions)
    fix_line_en = f"Fixed in version: {fixed_version}" if fixed_version else "Corrective update in preparation."
    fix_line_fr = f"Corrigé dans la version : {fixed_version}" if fixed_version else "Correctif en cours de préparation."
    fix_line_de = f"Behoben in Version: {fixed_version}" if fixed_version else "Korrekturupdate in Vorbereitung."

    notice_en = (
        f"# Security Advisory — {product_name} ({incident_id})\n\n"
        f"- **Classification:** {event_type}\n"
        f"- **Affected versions:** {ver_str}\n"
        f"- **CVEs:** {cve_str}\n"
        f"- **Status:** {fix_line_en}\n\n"
        f"## Summary\n{summary_en}\n\n"
        f"## Recommended Customer Action\n{mitigation_en}\n"
    )
    notice_fr = (
        f"# Avis de sécurité — {product_name} ({incident_id})\n\n"
        f"- **Classification :** {event_type}\n"
        f"- **Versions concernées :** {ver_str}\n"
        f"- **CVE :** {cve_str}\n"
        f"- **Statut :** {fix_line_fr}\n\n"
        f"## Résumé\n{summary_fr}\n\n"
        f"## Action recommandée pour les clients\n{mitigation_fr}\n"
    )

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
        "within24hEarlyWarning": early_on_time,
        "within72hNotification": notif_on_time,
        "customerNoticeEn": notice_en,
        "customerNoticeFr": notice_fr,
    }
    if summary_de is not None or mitigation_de is not None:
        package["customerNoticeDe"] = (
            f"# Sicherheitshinweis — {product_name} ({incident_id})\n\n"
            f"- **Klassifizierung:** {event_type}\n"
            f"- **Betroffene Versionen:** {ver_str}\n"
            f"- **CVEs:** {cve_str}\n"
            f"- **Status:** {fix_line_de}\n\n"
            f"## Zusammenfassung\n{summary_de or summary_en}\n\n"
            f"## Empfohlene Maßnahme für Kunden\n{mitigation_de or mitigation_en}\n"
        )
    return package
