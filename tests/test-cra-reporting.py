#!/usr/bin/env python3
"""Tests for EU CRA Art. 14 ENISA deadlines and bilingual EN/FR customer notices (TODO §43)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cra_reporting as cra  # noqa: E402


class CraReportingTests(unittest.TestCase):
    def test_24h_72h_14d_deadlines_and_bilingual_notices(self) -> None:
        t_aware = datetime(2026, 12, 11, 8, 0, 0, tzinfo=timezone.utc)
        t_fix = t_aware + timedelta(hours=36)
        t_sub = t_aware + timedelta(hours=12)

        pkg = cra.generate_cra_package(
            incident_id="CRA-2026-01",
            event_type="actively-exploited-vulnerability",
            product_name="Swirl Cloud",
            affected_versions=["v1.3.0", "v1.3.1"],
            cve_ids=["CVE-2026-99999"],
            summary_en="Actively exploited ingress parser vulnerability fixed in v1.3.2.",
            summary_fr="Vulnérabilité activement exploitée corrigée dans la version v1.3.2.",
            mitigation_en="Run ./install.sh --upgrade v1.3.2 immediately.",
            mitigation_fr="Exécutez ./install.sh --upgrade v1.3.2 immédiatement.",
            reporter_name="Alice Martin",
            deputy_name="Bob Bernard",
            aware_at=t_aware,
            submitted_at=t_sub,
            fix_available_at=t_fix,
            fixed_version="v1.3.2",
            summary_de="Aktiv ausgenutzte Sicherheitslücke in Version v1.3.2 behoben.",
            mitigation_de="Führen Sie ./install.sh --upgrade v1.3.2 umgehend aus.",
        )
        self.assertTrue(pkg["within24hEarlyWarning"])
        self.assertTrue(pkg["within72hNotification"])
        self.assertEqual(pkg["deadlines"]["earlyWarning24hDue"], "2026-12-12T08:00:00Z")
        self.assertEqual(pkg["deadlines"]["notification72hDue"], "2026-12-14T08:00:00Z")
        self.assertEqual(pkg["deadlines"]["finalReportDue"], "2026-12-26T20:00:00Z")
        self.assertIn("Security Advisory", pkg["customerNoticeEn"])
        self.assertIn("Avis de sécurité", pkg["customerNoticeFr"])
        self.assertIn("CVE-2026-99999", pkg["customerNoticeFr"])
        self.assertIn("Sicherheitshinweis", pkg["customerNoticeDe"])
        self.assertIn("Behoben in Version: v1.3.2", pkg["customerNoticeDe"])

    def test_duplicate_reporter_deputy_refused(self) -> None:
        t = datetime(2026, 12, 11, 8, 0, 0, tzinfo=timezone.utc)
        with self.assertRaises(cra.CraReportError):
            cra.generate_cra_package(
                incident_id="CRA-2026-02", event_type="severe-incident",
                product_name="Swirl Cloud", affected_versions=["v1.4.0"], cve_ids=[],
                summary_en="x", summary_fr="x", mitigation_en="y", mitigation_fr="y",
                reporter_name="Same Person", deputy_name="Same Person",
                aware_at=t, submitted_at=t,
            )


if __name__ == "__main__":
    unittest.main()
