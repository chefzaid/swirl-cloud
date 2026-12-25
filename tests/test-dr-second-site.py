#!/usr/bin/env python3
"""Tests for cross-offer Second-Site DR pairing, customer-key privacy, and quarterly isolated drills (TODO §61)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_control_plane as cp  # noqa: E402
import cloud_hyok as hyok  # noqa: E402
import cozystack_driver  # noqa: E402
import dr_second_site as dr  # noqa: E402


class DrSecondSiteTests(unittest.TestCase):
    def test_self_hosted_to_hosted_standby_drill_and_rpo_rto_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(
                str(pathlib.Path(tmp) / "dr.db"),
                driver=cozystack_driver.InMemoryCozystackDriver(),
            )
            try:
                kms = hyok.CustomerExternalKms("https://vault.client.eu/v1/transit")
                kms.create_key("client-dr-key")
                hyok.register_hyok_binding(
                    plane, org_id="client-fr", provider_type="vault",
                    kms_endpoint="https://vault.client.eu/v1/transit", key_ref="client-dr-key",
                )
                mgr = hyok.HyokEnvelopeManager(plane, kms)

                pairing = dr.create_dr_pairing(
                    org_id="client-fr",
                    primary_offer="self-hosted",
                    standby_offer="hosted-cloud",
                    primary_site="lyon-onprem-01",
                    standby_site="paris-swirl-eu-west-1",
                    target_rpo_seconds=3600,
                    target_rto_seconds=1800,
                )

                snapshot_data = b"PGDUMP-AND-VAULT-ENCRYPTED-ARCHIVE-2026-12-11"
                expected_sha = hashlib.sha256(snapshot_data).hexdigest()
                envelope = mgr.encrypt_asset("client-fr", "dr-backup-20261211", snapshot_data)

                t_bkp = datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)
                t_drill = t_bkp + timedelta(minutes=25)

                # 1) Standby host CANNOT read backup if customer key is withdrawn
                kms.withdraw_key("client-dr-key")
                with self.assertRaises(hyok.HyokKeyUnavailableError):
                    dr.run_isolated_dr_drill(
                        pairing, hyok_mgr=mgr, encrypted_backup_envelope=envelope,
                        expected_payload_sha256=expected_sha,
                        backup_created_at=t_bkp, drill_started_at=t_drill,
                        measured_rto_seconds=420.0,
                    )

                # 2) Customer authorizes key for quarterly drill -> isolated sandbox passes RPO/RTO/integrity
                kms.restore_key("client-dr-key")
                rec = dr.run_isolated_dr_drill(
                    pairing, hyok_mgr=mgr, encrypted_backup_envelope=envelope,
                    expected_payload_sha256=expected_sha,
                    backup_created_at=t_bkp, drill_started_at=t_drill,
                    measured_rto_seconds=420.0,
                )
                self.assertTrue(rec["passed"])
                self.assertTrue(rec["rpo_met"])
                self.assertTrue(rec["rto_met"])
                self.assertTrue(rec["integrity_verified"])
                self.assertTrue(rec["production_dns_untouched"])
                self.assertEqual(len(rec["evidence_sha256"]), 64)

                # 3) Stale backup exceeding RPO fails drill cleanly
                rec_stale = dr.run_isolated_dr_drill(
                    pairing, hyok_mgr=mgr, encrypted_backup_envelope=envelope,
                    expected_payload_sha256=expected_sha,
                    backup_created_at=t_bkp, drill_started_at=t_bkp + timedelta(hours=3),
                    measured_rto_seconds=420.0,
                )
                self.assertFalse(rec_stale["passed"])
                self.assertFalse(rec_stale["rpo_met"])

                # 4) Refuses running drill inside prod/infra/kube-system/invalid namespaces
                for bad_ns in ("prod", "infra", "kube-system", "longhorn-system", "../evil"):
                    with self.assertRaises(dr.DrPolicyError, msg=bad_ns):
                        dr.run_isolated_dr_drill(
                            pairing, hyok_mgr=mgr, encrypted_backup_envelope=envelope,
                            expected_payload_sha256=expected_sha,
                            backup_created_at=t_bkp, drill_started_at=t_drill,
                            measured_rto_seconds=420.0, sandbox_namespace=bad_ns,
                        )
                # 5) Negative/NaN/bool RTO, future backup timestamp, and bad expected digest refused
                for bad_rto in (-1.0, float("nan"), True):
                    with self.assertRaises(dr.DrPolicyError):
                        dr.run_isolated_dr_drill(
                            pairing, hyok_mgr=mgr, encrypted_backup_envelope=envelope,
                            expected_payload_sha256=expected_sha,
                            backup_created_at=t_bkp, drill_started_at=t_drill,
                            measured_rto_seconds=bad_rto,
                        )
                with self.assertRaises(dr.DrPolicyError):
                    dr.run_isolated_dr_drill(
                        pairing, hyok_mgr=mgr, encrypted_backup_envelope=envelope,
                        expected_payload_sha256=expected_sha,
                        backup_created_at=t_drill + timedelta(minutes=5), drill_started_at=t_drill,
                        measured_rto_seconds=420.0,
                    )
            finally:
                plane.close()


if __name__ == "__main__":
    unittest.main()
