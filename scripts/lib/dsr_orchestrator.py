#!/usr/bin/env python3
"""GDPR Art. 15-17 Data Subject Request (DSR) multi-system export & erasure orchestrator (TODO §36)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import re

EMAIL_RE = re.compile(r"^[^@\s\x00-\x08\x0e-\x1f\x7f]+@[^@\s.\x00-\x08\x0e-\x1f\x7f]+(?:\.[^@\s.\x00-\x08\x0e-\x1f\x7f]+)+\Z")
STATUTORY_DEADLINE_DAYS = 30


class DsrError(ValueError):
    """Raised when a DSR request or application privacy hook fails validation."""


class InMemoryPrivacyAdapter:
    """Reference adapter implementing the onboarding contract `privacy` hook (export/erase/verify)."""

    def __init__(self, system_name: str, records_by_email: dict[str, list[dict]], *, retain_anonymized_invoices: bool = False):
        self.system_name = system_name
        self._records: dict[str, list[dict]] = {k.lower(): list(v) for k, v in records_by_email.items()}
        self.retain_anonymized_invoices = retain_anonymized_invoices
        self.anonymized_archive: list[dict] = []

    def export_subject(self, email: str) -> list[dict]:
        return list(self._records.get(email.lower(), []))

    def erase_subject(self, email: str) -> dict:
        key = email.lower()
        removed = self._records.pop(key, [])
        anonymized = 0
        if self.retain_anonymized_invoices:
            for rec in removed:
                if rec.get("legal_retention"):
                    self.anonymized_archive.append({
                        "invoice_id": rec.get("invoice_id"),
                        "amount_eur": rec.get("amount_eur"),
                        "subject": "ANONYMIZED-GDPR-ART17",
                    })
                    anonymized += 1
        return {"erased_records": len(removed), "anonymized_legal_records": anonymized}

    def verify_erased(self, email: str) -> bool:
        return len(self._records.get(email.lower(), [])) == 0


def run_dsr_export(
    *,
    request_id: str,
    subject_email: str,
    adapters: list[InMemoryPrivacyAdapter],
    received_at: datetime,
    completed_at: datetime,
) -> dict:
    """Execute GDPR Art. 15 export across Keycloak, Odoo, and all privacy-hook applications."""
    if not isinstance(subject_email, str) or not EMAIL_RE.fullmatch(subject_email):
        raise DsrError(f"Invalid subject email {subject_email!r}")
    if completed_at < received_at:
        raise DsrError("completed_at cannot precede received_at")
    deadline = received_at + timedelta(days=STATUTORY_DEADLINE_DAYS)
    within_deadline = completed_at <= deadline

    per_system: dict[str, list[dict]] = {}
    total_records = 0
    for ad in adapters:
        recs = ad.export_subject(subject_email)
        per_system[ad.system_name] = recs
        total_records += len(recs)

    bundle = {
        "schemaVersion": 1,
        "dsrType": "gdpr-art15-export",
        "requestId": request_id,
        "subjectEmailHash": hashlib.sha256(subject_email.lower().encode("utf-8")).hexdigest(),
        "receivedAt": received_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "statutoryDeadlineAt": deadline.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "completedAt": completed_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "withinStatutoryDeadline": within_deadline,
        "totalRecords": total_records,
        "systems": per_system,
    }
    bundle["bundleSha256"] = hashlib.sha256(
        json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return bundle


def run_dsr_erasure(
    *,
    request_id: str,
    subject_email: str,
    adapters: list[InMemoryPrivacyAdapter],
    received_at: datetime,
    completed_at: datetime,
) -> dict:
    """Execute GDPR Art. 17 erasure across all systems and verify zero residual PII."""
    if not isinstance(subject_email, str) or not EMAIL_RE.fullmatch(subject_email):
        raise DsrError(f"Invalid subject email {subject_email!r}")
    if completed_at < received_at:
        raise DsrError("completed_at cannot precede received_at")
    deadline = received_at + timedelta(days=STATUTORY_DEADLINE_DAYS)
    within_deadline = completed_at <= deadline

    outcomes: dict[str, dict] = {}
    residual_systems: list[str] = []
    for ad in adapters:
        res = ad.erase_subject(subject_email)
        clean = ad.verify_erased(subject_email)
        if not clean:
            residual_systems.append(ad.system_name)
        outcomes[ad.system_name] = {**res, "verified_zero_residual_pii": clean}

    receipt = {
        "schemaVersion": 1,
        "dsrType": "gdpr-art17-erasure",
        "requestId": request_id,
        "subjectEmailHash": hashlib.sha256(subject_email.lower().encode("utf-8")).hexdigest(),
        "receivedAt": received_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "statutoryDeadlineAt": deadline.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "completedAt": completed_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "withinStatutoryDeadline": within_deadline,
        "verifiedCleanAcrossAllSystems": len(residual_systems) == 0,
        "residualSystems": residual_systems,
        "systems": outcomes,
    }
    receipt["receiptSha256"] = hashlib.sha256(
        json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return receipt
