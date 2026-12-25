#!/usr/bin/env python3
"""Tests for Vault key custody hardening, off-host unseal, and dedicated evidence-signer (TODO §63)."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import vault_key_custody as vkc  # noqa: E402

CLI = ROOT / "scripts/audit-vault-custody.py"


class VaultKeyCustodyTests(unittest.TestCase):
    def test_hardened_custody_passes_and_single_key_on_host_fails(self):
        # 1) Legacy single-key on-host + archive leak fails custody audit
        legacy = vkc.audit_vault_custody({
            "seal_type": "shamir",
            "key_shares": 1,
            "key_threshold": 1,
            "host_secret_files": ["/var/lib/swirl-cloud/vault-unseal-key", "/var/lib/swirl-cloud/vault-bootstrap-token"],
            "archive_entries": ["vault/vault-unseal-key", "postgres/all.sql.gz"],
            "root_token_revoked": False,
            "evidence_signer_mode": "root-token",
            "listener_tls_enabled": False,
        })
        self.assertFalse(legacy["disk_and_archive_cannot_open_vault"])
        self.assertFalse(legacy["fully_hardened"])
        self.assertEqual(len(legacy["findings"]), 5)

        # 2) Product-hardened external KMS auto-unseal + revoked root + dedicated signer + TLS passes 5/5
        hardened_state = {
            "seal_type": "transit",
            "key_shares": 5,
            "key_threshold": 3,
            "host_secret_files": ["/etc/swirl-cloud/install.env"],
            "archive_entries": ["postgres/all.sql.gz", "k3s/state.db"],
            "root_token_revoked": True,
            "evidence_signer_mode": "dedicated-transit-key",
            "listener_tls_enabled": True,
        }
        hardened = vkc.audit_vault_custody(hardened_state)
        self.assertTrue(hardened["disk_and_archive_cannot_open_vault"])
        self.assertTrue(hardened["fully_hardened"])
        self.assertEqual(hardened["findings"], [])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "state.json"
            p.write_text(json.dumps(hardened_state), encoding="utf-8")
            proc = subprocess.run([sys.executable, str(CLI), "--audit-config", str(p), "--json"], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(json.loads(proc.stdout)["fully_hardened"])

    def test_shamir_validation_autounseal_hcl_and_dedicated_signer_policy(self):
        shamir = vkc.validate_shamir_params(key_shares=5, key_threshold=3)
        self.assertIn("-key-shares=5", shamir["init_command"])
        self.assertIn("-key-threshold=3", shamir["init_command"])
        with self.assertRaises(vkc.VaultCustodyError):
            vkc.validate_shamir_params(key_shares=1, key_threshold=1)
        with self.assertRaises(vkc.VaultCustodyError):
            vkc.validate_shamir_params(key_shares=3, key_threshold=1)
        with self.assertRaises(vkc.VaultCustodyError):
            vkc.validate_shamir_params(key_shares=True, key_threshold=True)

        # Impossible Shamir threshold > shares must fail custody audit
        impossible = vkc.audit_vault_custody({
            "seal_type": "shamir",
            "key_shares": 3,
            "key_threshold": 5,
            "host_secret_files": [],
            "archive_entries": [],
            "root_token_revoked": True,
            "evidence_signer_mode": "dedicated-transit-key",
            "listener_tls_enabled": True,
        })
        self.assertFalse(impossible["checks"]["unseal_keys_off_host"])
        self.assertFalse(impossible["fully_hardened"])

        hcl = vkc.render_transit_autounseal_hcl(kms_address="https://kms.eu.example:8200")
        self.assertIn('seal "transit"', hcl)
        self.assertIn('tls_skip_verify = "false"', hcl)
        with self.assertRaises(vkc.VaultCustodyError):
            vkc.render_transit_autounseal_hcl(kms_address="http://insecure.example:8200")
        with self.assertRaises(vkc.VaultCustodyError):
            vkc.render_transit_autounseal_hcl(kms_address="https://169.254.169.254:8200")
        with self.assertRaises(vkc.VaultCustodyError):
            vkc.render_transit_autounseal_hcl(
                kms_address="https://kms.eu.example:8200",
                ca_cert_path='/vault/tls/ca.crt"\n  tls_skip_verify = "true"\n  #',
            )
        with self.assertRaises(vkc.VaultCustodyError):
            vkc.render_evidence_signer_bundle(key_name='bad"\npath "*" { capabilities = ["sudo"] }')

        signer = vkc.render_evidence_signer_bundle()
        self.assertFalse(signer["key_create_payload"]["exportable"])
        self.assertEqual(signer["key_create_payload"]["type"], "ed25519")
        self.assertIn('path "transit/sign/swirl-evidence-signer"', signer["policy_hcl"])
        self.assertNotIn('"sudo"', signer["policy_hcl"])
        self.assertNotIn('"sys/', signer["policy_hcl"])
        self.assertNotIn("secret/", signer["policy_hcl"])

        # String "false" custody flags, bare-string host_secret_files, HCL interpolation, and bad SA refused
        str_false_audit = vkc.audit_vault_custody({
            "seal_type": "transit",
            "host_secret_files": [],
            "archive_entries": [],
            "root_token_revoked": "false",
            "evidence_signer_mode": "dedicated-transit-key",
            "listener_tls_enabled": "false",
        })
        self.assertFalse(str_false_audit["checks"]["root_token_revoked"])
        self.assertFalse(str_false_audit["checks"]["listener_tls_enabled"])
        self.assertFalse(str_false_audit["disk_and_archive_cannot_open_vault"])
        with self.assertRaises(vkc.VaultCustodyError):
            vkc.audit_vault_custody({"host_secret_files": "/var/lib/vault-root-token"})
        with self.assertRaises(vkc.VaultCustodyError):
            vkc.render_transit_autounseal_hcl(kms_address="https://kms.eu.example:8200", ca_cert_path="/vault/${env.SECRET}")
        with self.assertRaises(vkc.VaultCustodyError):
            vkc.render_evidence_signer_bundle(service_account="bad SA!")

    def test_live_custody_collector_detects_on_host_keys_and_plain_http(self):
        import importlib.util
        from unittest import mock

        spec = importlib.util.spec_from_file_location("vault_cust_cli", CLI)
        cli_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli_mod)

        def fake_runner(cmd, **kwargs):
            s = " ".join(cmd)
            if "vault_runtime_pod" in s:
                return mock.Mock(returncode=0, stdout="vault-0\n", stderr="")
            if "vault status" in s:
                return mock.Mock(returncode=0, stdout=json.dumps({"type": "shamir", "n": 1, "t": 1}), stderr="")
            if "test -e /var/lib/swirl-cloud/recovery-kit.json" in s:
                return mock.Mock(returncode=1, stdout="", stderr="")
            if "test -e /var/lib/swirl-cloud/vault-" in s:
                return mock.Mock(returncode=0, stdout="", stderr="")
            if "get pod vault-0" in s:
                return mock.Mock(returncode=0, stdout=json.dumps({
                    "spec": {"containers": [{"name": "vault", "env": [{"name": "VAULT_ADDR", "value": "http://127.0.0.1:8200"}]}]}
                }), stderr="")
            if "cat /var/lib/swirl-cloud/vault-bootstrap-token" in s:
                return mock.Mock(returncode=0, stdout="tok\n", stderr="")
            if "transit/keys/swirl-evidence-signer" in s:
                return mock.Mock(returncode=1, stdout="", stderr="")
            raise AssertionError(f"Unexpected command: {cmd}")

        with mock.patch.object(Path, "stat", side_effect=PermissionError("denied")), \
                mock.patch.object(cli_mod.os, "geteuid", return_value=1000):
            state = cli_mod.collect_live_custody_state(runner=fake_runner)
        report = vkc.audit_vault_custody(state)
        self.assertFalse(report["disk_and_archive_cannot_open_vault"])
        self.assertEqual(5, len(report["findings"]))


if __name__ == "__main__":
    unittest.main()
