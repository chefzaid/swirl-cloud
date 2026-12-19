#!/usr/bin/env python3
"""Tests for GDPR Art. 15-17 Data Subject Request multi-system export & erasure orchestrator (TODO §36)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import dsr_orchestrator as dsr  # noqa: E402


class DsrOrchestratorTests(unittest.TestCase):
    def test_end_to_end_export_and_erasure_across_keycloak_odoo_and_app_hook(self) -> None:
        subject = "claire.dupont@example.fr"
        other = "jean.martin@example.fr"
        kc = dsr.InMemoryPrivacyAdapter("keycloak", {
            subject: [{"user_id": "u-1", "email": subject, "groups": ["customers"]}],
            other: [{"user_id": "u-2", "email": other}],
        })
        odoo = dsr.InMemoryPrivacyAdapter("odoo", {
            subject: [
                {"contact_id": 42, "email": subject},
                {"invoice_id": "INV-2026-88", "amount_eur": 120.0, "legal_retention": True},
            ],
        }, retain_anonymized_invoices=True)
        app_hook = dsr.InMemoryPrivacyAdapter("app:crm-portal", {
            subject: [{"profile_id": "p-9", "email": subject, "notes": "hello"}],
        })
        adapters = [kc, odoo, app_hook]

        t_recv = datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc)
        t_done = t_recv + timedelta(days=5)

        # 1) Art. 15 Export collects across all 3 systems within 30-day statutory deadline
        exp = dsr.run_dsr_export(
            request_id="DSR-2026-001", subject_email=subject,
            adapters=adapters, received_at=t_recv, completed_at=t_done,
        )
        self.assertTrue(exp["withinStatutoryDeadline"])
        self.assertEqual(exp["totalRecords"], 4)
        self.assertEqual(set(exp["systems"]), {"keycloak", "odoo", "app:crm-portal"})

        # 2) Art. 17 Erasure removes all PII, anonymizes legal-retention invoice, leaves other users intact
        er = dsr.run_dsr_erasure(
            request_id="DSR-2026-001", subject_email=subject,
            adapters=adapters, received_at=t_recv, completed_at=t_done,
        )
        self.assertTrue(er["verifiedCleanAcrossAllSystems"])
        self.assertEqual(er["systems"]["odoo"]["anonymized_legal_records"], 1)
        self.assertEqual(len(odoo.anonymized_archive), 1)
        self.assertEqual(odoo.anonymized_archive[0]["subject"], "ANONYMIZED-GDPR-ART17")
        # Other user untouched
        self.assertEqual(len(kc.export_subject(other)), 1)

        # 3) Late request (>30 days) flagged as outside statutory deadline
        late = dsr.run_dsr_export(
            request_id="DSR-2026-LATE", subject_email=other,
            adapters=adapters, received_at=t_recv, completed_at=t_recv + timedelta(days=35),
        )
        self.assertFalse(late["withinStatutoryDeadline"])

        # 4) Control-character email and inverted timestamps refused
        with self.assertRaises(dsr.DsrError):
            dsr.run_dsr_export(
                request_id="DSR-BAD1", subject_email="claire@example.fr\n",
                adapters=adapters, received_at=t_recv, completed_at=t_done,
            )
        with self.assertRaises(dsr.DsrError):
            dsr.run_dsr_erasure(
                request_id="DSR-BAD2", subject_email=subject,
                adapters=adapters, received_at=t_done, completed_at=t_recv,
            )


if __name__ == "__main__":
    unittest.main()
