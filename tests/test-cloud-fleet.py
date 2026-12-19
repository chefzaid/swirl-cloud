#!/usr/bin/env python3
"""Tests for multi-cluster fleet registration, zero-PII enforcement, and partner isolation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_control_plane as cp  # noqa: E402
import cloud_fleet  # noqa: E402
import cozystack_driver  # noqa: E402


class CloudFleetTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = str(pathlib.Path(self._tmp.name) / "fleet.db")
        self.plane = cp.CloudControlPlane(self.db, driver=cozystack_driver.InMemoryCozystackDriver())
        self.now = datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)

    def tearDown(self) -> None:
        self.plane.close()
        self._tmp.cleanup()

    def _valid_hb(self, inst_id: str, partner_id: str, **overrides) -> dict:
        hb = {
            "installation_id": inst_id,
            "partner_id": partner_id,
            "release_version": "v1.4.0",
            "sizing_profile": "standard",
            "sector_profile": "fintech-dora",
            "sovereignty_mode": "strict",
            "country_code": "FR",
            "node_count": 3,
            "compliance_pass_ratio": 0.98,
            "active_alerts": 0,
            "eol_warnings": 0,
            "last_backup_at": cp.iso(self.now - timedelta(hours=3)),
            "last_restore_drill_at": cp.iso(self.now - timedelta(days=30)),
            "metadata": {"iaas": "ovh-eu"},
        }
        hb.update(overrides)
        return hb

    def test_partner_isolation_and_hijack_refusal(self) -> None:
        cloud_fleet.record_heartbeat(self.plane, self._valid_hb("inst-a-01", "partner-alpha"), now=self.now)
        cloud_fleet.record_heartbeat(self.plane, self._valid_hb("inst-b-01", "partner-beta"), now=self.now)

        alpha_list = cloud_fleet.list_installations(self.plane, partner_id="partner-alpha")
        self.assertEqual([i["installation_id"] for i in alpha_list], ["inst-a-01"])

        # Cross-partner read refused
        with self.assertRaises(cp.AuthorizationError):
            cloud_fleet.get_installation(self.plane, "inst-b-01", partner_id="partner-alpha")

        # Cross-partner overwrite / hijack refused
        with self.assertRaises(cp.AuthorizationError):
            cloud_fleet.record_heartbeat(self.plane, self._valid_hb("inst-b-01", "partner-alpha"), now=self.now)

        # Cross-partner enrollment key hijack refused (against both heartbeats and existing keys)
        with self.assertRaises(cp.AuthorizationError):
            cloud_fleet.enroll_installation(self.plane, installation_id="inst-b-01", partner_id="partner-alpha")
        cloud_fleet.enroll_installation(self.plane, installation_id="inst-enroll-only", partner_id="partner-alpha")
        with self.assertRaises(cp.AuthorizationError):
            cloud_fleet.enroll_installation(self.plane, installation_id="inst-enroll-only", partner_id="partner-beta")

    def test_zero_pii_guard_rejects_customer_data(self) -> None:
        # Forbidden key at top level
        bad1 = self._valid_hb("inst-pii-1", "partner-alpha")
        bad1["customer_name"] = "Secret Corp"
        with self.assertRaises(cloud_fleet.FleetError):
            cloud_fleet.record_heartbeat(self.plane, bad1, now=self.now)

        # Forbidden key nested in metadata
        bad2 = self._valid_hb("inst-pii-2", "partner-alpha", metadata={"domain": "client.example.fr"})
        with self.assertRaises(cloud_fleet.FleetError):
            cloud_fleet.record_heartbeat(self.plane, bad2, now=self.now)

        # Email value smuggled in arbitrary metadata key
        bad3 = self._valid_hb("inst-pii-3", "partner-alpha", metadata={"contact_note": "ops@client.fr"})
        with self.assertRaises(cloud_fleet.FleetError):
            cloud_fleet.record_heartbeat(self.plane, bad3, now=self.now)

        # Unknown top-level field
        bad4 = self._valid_hb("inst-pii-4", "partner-alpha")
        bad4["extra_blob"] = "nope"
        with self.assertRaises(cloud_fleet.FleetError):
            cloud_fleet.record_heartbeat(self.plane, bad4, now=self.now)

    def test_fleet_health_flags_all_drift_conditions(self) -> None:
        # Healthy cluster
        cloud_fleet.record_heartbeat(
            self.plane, self._valid_hb("inst-healthy", "partner-msp"), now=self.now - timedelta(hours=1)
        )
        # Degraded cluster: stale heartbeat, old backup, >183d drill, low compliance, alerts, EOL, N-2 version
        cloud_fleet.record_heartbeat(
            self.plane,
            self._valid_hb(
                "inst-degraded",
                "partner-msp",
                release_version="v1.2.0",
                compliance_pass_ratio=0.81,
                active_alerts=2,
                eol_warnings=1,
                last_backup_at=cp.iso(self.now - timedelta(hours=48)),
                last_restore_drill_at=cp.iso(self.now - timedelta(days=200)),
            ),
            now=self.now - timedelta(hours=36),
        )

        report = cloud_fleet.fleet_health_report(
            self.plane, partner_id="partner-msp", current_release="v1.4.0", now=self.now
        )
        self.assertEqual(report["total_installations"], 2)
        self.assertEqual(report["healthy_installations"], 1)
        self.assertEqual(report["attention_required"], 1)
        self.assertEqual(report["total_nodes"], 6)

        issues = " | ".join(report["attention"][0]["issues"])
        for token in (
            "stale_heartbeat",
            "backup_overdue",
            "restore_drill_overdue",
            "compliance_below_target",
            "active_alerts",
            "eol_warnings",
            "version_behind_n_minus_1",
        ):
            self.assertIn(token, issues)

    def test_rejects_non_numeric_fields_and_malformed_signed_body(self) -> None:
        import hashlib
        import hmac

        for bad in (
            {"node_count": None},
            {"node_count": True},
            {"compliance_pass_ratio": float("nan")},
            {"active_alerts": "two"},
        ):
            with self.assertRaises(cloud_fleet.FleetError):
                cloud_fleet.record_heartbeat(self.plane, self._valid_hb("inst-bad-num", "partner-msp", **bad), now=self.now)

        enrolled = cloud_fleet.enroll_installation(self.plane, installation_id="inst-sig-bad", partner_id="partner-msp")
        raw = b"{not-json"
        sig = "sha256=" + hmac.new(enrolled["hmac_secret"].encode("utf-8"), raw, hashlib.sha256).hexdigest()
        with self.assertRaises(cloud_fleet.FleetError):
            cloud_fleet.verify_and_ingest_signed_heartbeat(
                self.plane, installation_id="inst-sig-bad", raw_body=raw, signature_header=sig
            )


if __name__ == "__main__":
    unittest.main()
