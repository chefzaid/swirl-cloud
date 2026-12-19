#!/usr/bin/env python3
"""Tests for security awareness & phishing exercise policy/metrics tracker (scripts/lib/security_awareness.py)."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import security_awareness as sa  # noqa: E402


class SecurityAwarenessTest(unittest.TestCase):
    def test_authorized_campaign_records_anonymized_metrics_and_prometheus_output(self):
        c1 = sa.authorize_campaign(
            campaign_id="q1-2026-oauth-consent",
            title="OAuth Consent Phishing Awareness",
            training_module_url="https://docs.example.eu/training/oauth-consent",
            employer_authorization_ref="HR-AUTH-2026-01",
            authorized_by="DPO & General Manager",
            authorized_at="2026-01-10T09:00:00Z",
            staff_notice_sent_at="2026-01-15T09:00:00Z",
            scheduled_start_at="2026-01-20T09:00:00Z",
        )
        c1 = sa.record_campaign_metrics(
            c1,
            sent_count=100,
            clicked_count=8,
            reported_count=74,
            training_completed_count=96,
        )
        self.assertEqual(c1["metrics"]["click_rate"], 0.08)
        self.assertEqual(c1["metrics"]["report_rate"], 0.74)
        self.assertEqual(c1["metrics"]["training_completion_rate"], 0.96)

        summary = sa.build_nis2_evidence_summary([c1])
        self.assertEqual(summary["framework_article"], "NIS2 Art. 21(2)(g)")
        self.assertTrue(summary["anonymized_aggregates_only"])
        self.assertEqual(summary["completed_campaigns"], 1)
        self.assertEqual(summary["aggregate_report_rate"], 0.74)

        prom = sa.render_prometheus_metrics([c1])
        self.assertIn("swirl_security_awareness_campaigns_total 1", prom)
        self.assertIn('swirl_security_awareness_click_ratio{campaign="q1-2026-oauth-consent"} 0.08', prom)
        self.assertIn('swirl_security_awareness_report_ratio{campaign="q1-2026-oauth-consent"} 0.74', prom)

    def test_refuses_missing_authorization_late_notice_or_individual_pii_exports(self):
        with self.assertRaises(sa.SecurityAwarenessError):
            sa.authorize_campaign(
                campaign_id="bad-unauth",
                title="No Auth",
                training_module_url="https://docs.example.eu/training/1",
                employer_authorization_ref="",
                authorized_by="Manager",
                authorized_at="2026-01-10T09:00:00Z",
                staff_notice_sent_at="2026-01-15T09:00:00Z",
                scheduled_start_at="2026-01-20T09:00:00Z",
            )

        with self.assertRaises(sa.SecurityAwarenessError):
            sa.authorize_campaign(
                campaign_id="bad-late-notice",
                title="Unannounced",
                training_module_url="https://docs.example.eu/training/1",
                employer_authorization_ref="HR-AUTH-2026-02",
                authorized_by="Manager",
                authorized_at="2026-01-10T09:00:00Z",
                staff_notice_sent_at="2026-01-21T09:00:00Z",
                scheduled_start_at="2026-01-20T09:00:00Z",
            )

        valid = sa.authorize_campaign(
            campaign_id="q2-2026-invoice",
            title="Fake Invoice Awareness",
            training_module_url="https://docs.example.eu/training/invoice",
            employer_authorization_ref="HR-AUTH-2026-03",
            authorized_by="DPO",
            authorized_at="2026-04-01T09:00:00Z",
            staff_notice_sent_at="2026-04-05T09:00:00Z",
            scheduled_start_at="2026-04-10T09:00:00Z",
        )
        with self.assertRaises(sa.SecurityAwarenessError):
            sa.record_campaign_metrics(
                valid,
                sent_count=50,
                clicked_count=3,
                reported_count=40,
                training_completed_count=50,
                extra={"clicked_users": ["alice@example.eu"]},
            )
        # Nested PII keys, trailing-newline campaign_id, and bool counts refused
        with self.assertRaises(sa.SecurityAwarenessError):
            sa.record_campaign_metrics(
                valid, sent_count=50, clicked_count=3, reported_count=40, training_completed_count=50,
                extra={"department": {"nested": [{"email": "bob@example.eu"}]}},
            )
        with self.assertRaises(sa.SecurityAwarenessError):
            sa.authorize_campaign(
                campaign_id="q2-2026-evil\n",
                title="Newline injection",
                training_module_url="https://docs.example.eu/training/1",
                employer_authorization_ref="HR-AUTH-2026-04",
                authorized_by="DPO",
                authorized_at="2026-04-01T09:00:00Z",
                staff_notice_sent_at="2026-04-05T09:00:00Z",
                scheduled_start_at="2026-04-10T09:00:00Z",
            )
        with self.assertRaises(sa.SecurityAwarenessError):
            sa.record_campaign_metrics(
                valid, sent_count=True, clicked_count=False, reported_count=0, training_completed_count=0,  # type: ignore[arg-type]
            )


if __name__ == "__main__":
    unittest.main()
