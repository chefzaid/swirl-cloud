#!/usr/bin/env python3
"""Tests for HYOK (Hold Your Own Key) customer-managed KMS envelope encryption and kill-switch (TODO §61)."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_control_plane as cp  # noqa: E402
import cloud_hyok as hyok  # noqa: E402
import cozystack_driver  # noqa: E402


class CloudHyokTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = pathlib.Path(self._tmp.name) / "hyok.db"
        self.plane = cp.CloudControlPlane(
            str(self.db_path), driver=cozystack_driver.InMemoryCozystackDriver()
        )
        self.kms = hyok.CustomerExternalKms("https://openbao.bank-eu.example/v1/transit")
        self.kms.create_key("bank-eu-master-2026")
        self.mgr = hyok.HyokEnvelopeManager(self.plane, self.kms)

    def tearDown(self) -> None:
        self.plane.close()
        self._tmp.cleanup()

    def test_binding_rejects_insecure_url_or_inline_credentials(self) -> None:
        with self.assertRaises(hyok.HyokError):
            hyok.register_hyok_binding(
                self.plane, org_id="bank-eu", provider_type="openbao",
                kms_endpoint="http://openbao.bank-eu.example/v1/transit",
                key_ref="bank-eu-master-2026",
            )
        with self.assertRaises(hyok.HyokError):
            hyok.register_hyok_binding(
                self.plane, org_id="bank-eu", provider_type="vault",
                kms_endpoint="https://user:pass@vault.bank-eu.example/v1/transit",
                key_ref="bank-eu-master-2026",
            )
        for bad_endpoint in (
            "https://127.0.0.1/v1/transit",
            "https://169.254.169.254/v1/transit",
            "https://vault.infra.svc.cluster.local:8200/v1/transit",
            "https://vault/v1/transit",
        ):
            with self.assertRaises(hyok.HyokError):
                hyok.register_hyok_binding(
                    self.plane, org_id="bank-eu", provider_type="vault",
                    kms_endpoint=bad_endpoint, key_ref="bank-eu-master-2026",
                )

    def test_withdraw_halts_workloads_and_makes_data_unreadable_until_restored(self) -> None:
        hyok.register_hyok_binding(
            self.plane, org_id="bank-eu", provider_type="openbao",
            kms_endpoint="https://openbao.bank-eu.example/v1/transit",
            key_ref="bank-eu-master-2026",
        )
        vm, _ = self.plane.create_resource(
            org_id="bank-eu", project_id="core", kind="vm", name="ledger-vm",
            size="vm-standard-2", region="eu-west-1", actor="alice", role="developer",
        )
        self.plane.reconcile_all()

        # Encrypt volume & backup payloads
        vol_secret = b"SENSITIVE-EU-LEDGER-BLOCK-DATA-2026"
        env_vol = self.mgr.encrypt_asset("bank-eu", "vol-ledger-01", vol_secret)
        self.assertNotIn(vol_secret, env_vol["ciphertext_b64"].encode("ascii"))

        # Confirm zero plaintext key material or payload in SQLite file on disk
        raw_db = self.db_path.read_bytes()
        self.assertNotIn(vol_secret, raw_db)

        # Normal decrypt works and logs unwrap on customer's KMS audit log
        self.assertEqual(self.mgr.decrypt_asset(env_vol), vol_secret)
        self.assertTrue(any(e["event"] == "key.unwrap" and e["result"] == "ok" for e in self.kms.customer_audit_log))

        # Customer withdraws key -> platform evicts volatile DEKs & stops all org resources
        self.kms.withdraw_key("bank-eu-master-2026", reason="audit-drill")
        outcome = self.mgr.handle_key_withdrawal("bank-eu")
        self.assertEqual(outcome["evicted_memory_deks"], 1)
        self.assertIn(vm["id"], outcome["stopped_resources"])
        self.assertEqual(self.plane.get_resource(vm["id"], actor="alice", role="developer")["desired_state"], "stopped")

        # Even with full access to ciphertext & DB, decryption fails
        with self.assertRaises(hyok.HyokKeyUnavailableError):
            self.mgr.decrypt_asset(env_vol)

        # Customer restores key -> data decrypts identically bit-for-bit
        self.kms.restore_key("bank-eu-master-2026")
        self.mgr.handle_key_restoration("bank-eu")
        self.assertEqual(self.mgr.decrypt_asset(env_vol), vol_secret)

        # End of contract: customer destroys key -> permanent cryptographic erasure certified
        self.kms.destroy_key("bank-eu-master-2026")
        cert = self.mgr.certify_cryptographic_erasure("bank-eu", env_vol)
        self.assertEqual(cert["certificateType"], "cryptographic-erasure-hyok-v1")
        self.assertEqual(cert["ciphertext_sha256"], env_vol["ciphertext_sha256"])
        with self.assertRaises(hyok.HyokKeyUnavailableError):
            self.mgr.decrypt_asset(env_vol)
        # Destroyed HYOK binding cannot be restored or used to encrypt, and cross-org erasure certification is refused
        with self.assertRaises(hyok.HyokError):
            self.mgr.handle_key_restoration("bank-eu")
        with self.assertRaises(hyok.HyokKeyUnavailableError):
            self.mgr.encrypt_asset("bank-eu", "vol-new", b"data")
        with self.assertRaises(hyok.HyokError):
            self.mgr.certify_cryptographic_erasure("other-org", env_vol)


if __name__ == "__main__":
    unittest.main()
