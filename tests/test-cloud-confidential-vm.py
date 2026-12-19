#!/usr/bin/env python3
"""Tests for AMD SEV-SNP Confidential VM KubeVirt manifests and ECDSA-P384 attestation secret gate."""

from __future__ import annotations

import pathlib
import sys
import unittest

from cryptography.hazmat.primitives.asymmetric import ec

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_confidential_vm as cvm  # noqa: E402


class CloudConfidentialVmTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vcek_priv = ec.generate_private_key(ec.SECP384R1())
        cls.vcek_pub = cls.vcek_priv.public_key()
        cls.rogue_priv = ec.generate_private_key(ec.SECP384R1())
        cls.expected_measurement = "a" * 96
        cls.nonce = "fresh-nonce-2026-12-11"

    def _valid_report(self, **overrides) -> dict:
        rep = {
            "platform": "amd-sev-snp",
            "vmpl": 0,
            "policy_debug_allowed": False,
            "measurement_sha384": self.expected_measurement,
            "report_data_nonce": self.nonce,
            "chip_id": "epyc-genoa-eu-001",
            "reported_tcb": {"bootloader": 4, "tee": 0, "snp": 16, "microcode": 211},
        }
        rep.update(overrides)
        return rep

    def test_kubevirt_sev_snp_manifest_hardening(self) -> None:
        vm = cvm.render_sev_snp_vm_manifest(
            org_id="bank-eu", project_id="vault", name="enclave-1",
            vcpu=4, memory_mib=16384, expected_measurement=self.expected_measurement,
        )
        spec = vm["spec"]["template"]["spec"]
        self.assertEqual(spec["nodeSelector"]["swirl.cloud/amd-sev-snp"], "true")
        self.assertTrue(spec["domain"]["launchSecurity"]["sev"]["policy"]["encryptedState"])
        self.assertTrue(spec["domain"]["launchSecurity"]["sev"]["policy"]["noDebug"])
        self.assertFalse(spec["domain"]["devices"]["autoattachMemBalloon"])

        # DNS label validation and bool/range guards
        with self.assertRaises(ValueError):
            cvm.render_sev_snp_vm_manifest(org_id="../kube-system", project_id="vault", name="enclave-1")
        with self.assertRaises(ValueError):
            cvm.render_sev_snp_vm_manifest(org_id="bank-eu", project_id="vault", name="enclave-1", vcpu=True)
        with self.assertRaises(ValueError):
            cvm.render_sev_snp_vm_manifest(org_id="bank-eu", project_id="vault", name="enclave-1", disk_gib=5)

    def test_valid_attestation_releases_secret_and_attacks_fail_closed(self) -> None:
        signed_ok = cvm.sign_attestation_report(self._valid_report(), self.vcek_priv)
        released = cvm.release_secret_if_attested(
            signed_ok,
            vcek_public_key=self.vcek_pub,
            allowed_measurements={self.expected_measurement},
            expected_nonce=self.nonce,
            secret_payload={"db_key": "top-secret-bootstrap"},
        )
        self.assertTrue(released["released"])
        self.assertEqual(released["secret"]["db_key"], "top-secret-bootstrap")

        # 1) Wrong VCEK signing key refused
        forged = cvm.sign_attestation_report(self._valid_report(), self.rogue_priv)
        with self.assertRaises(cvm.AttestationError):
            cvm.release_secret_if_attested(
                forged, vcek_public_key=self.vcek_pub,
                allowed_measurements={self.expected_measurement}, expected_nonce=self.nonce,
                secret_payload={"db_key": "x"},
            )

        # 2) Debug mode enabled refused
        debug_on = cvm.sign_attestation_report(self._valid_report(policy_debug_allowed=True), self.vcek_priv)
        with self.assertRaisesRegex(cvm.AttestationError, "debug"):
            cvm.release_secret_if_attested(
                debug_on, vcek_public_key=self.vcek_pub,
                allowed_measurements={self.expected_measurement}, expected_nonce=self.nonce,
                secret_payload={"db_key": "x"},
            )

        # 3) Replayed nonce refused
        replay = cvm.sign_attestation_report(self._valid_report(report_data_nonce="old-nonce"), self.vcek_priv)
        with self.assertRaisesRegex(cvm.AttestationError, "nonce"):
            cvm.release_secret_if_attested(
                replay, vcek_public_key=self.vcek_pub,
                allowed_measurements={self.expected_measurement}, expected_nonce=self.nonce,
                secret_payload={"db_key": "x"},
            )

        # 4) Modified kernel/OVMF measurement refused
        bad_meas = cvm.sign_attestation_report(self._valid_report(measurement_sha384="f" * 96), self.vcek_priv)
        with self.assertRaisesRegex(cvm.AttestationError, "measurement"):
            cvm.release_secret_if_attested(
                bad_meas, vcek_public_key=self.vcek_pub,
                allowed_measurements={self.expected_measurement}, expected_nonce=self.nonce,
                secret_payload={"db_key": "x"},
            )

        # 5) Microcode/TCB rollback refused
        old_tcb = cvm.sign_attestation_report(
            self._valid_report(reported_tcb={"bootloader": 3, "tee": 0, "snp": 14, "microcode": 100}),
            self.vcek_priv,
        )
        with self.assertRaisesRegex(cvm.AttestationError, "TCB"):
            cvm.release_secret_if_attested(
                old_tcb, vcek_public_key=self.vcek_pub,
                allowed_measurements={self.expected_measurement}, expected_nonce=self.nonce,
                secret_payload={"db_key": "x"},
            )

        # 6) Boolean vmpl=False and empty expected_nonce must be refused
        bool_vmpl = cvm.sign_attestation_report(self._valid_report(vmpl=False), self.vcek_priv)
        with self.assertRaisesRegex(cvm.AttestationError, "VMPL"):
            cvm.release_secret_if_attested(
                bool_vmpl, vcek_public_key=self.vcek_pub,
                allowed_measurements={self.expected_measurement}, expected_nonce=self.nonce,
                secret_payload={"db_key": "x"},
            )
        with self.assertRaisesRegex(cvm.AttestationError, "expected_nonce"):
            cvm.release_secret_if_attested(
                signed_ok, vcek_public_key=self.vcek_pub,
                allowed_measurements={self.expected_measurement}, expected_nonce="",
                secret_payload={"db_key": "x"},
            )
        with self.assertRaisesRegex(cvm.AttestationError, "allowed_measurements"):
            cvm.release_secret_if_attested(
                signed_ok, vcek_public_key=self.vcek_pub,
                allowed_measurements=self.expected_measurement,  # type: ignore[arg-type]
                expected_nonce=self.nonce,
                secret_payload={"db_key": "x"},
            )


if __name__ == "__main__":
    unittest.main()
