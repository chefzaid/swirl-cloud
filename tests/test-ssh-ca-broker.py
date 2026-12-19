#!/usr/bin/env python3
"""Tests for short-lived SSH CA certificate broker (uses real ssh-keygen)."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import ssh_ca_broker as sshca  # noqa: E402


class SshCaBrokerTest(unittest.TestCase):
    def test_signs_real_working_day_openssh_cert_and_rejects_overlong_or_non_admin(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            ca_key = t / "ca_ed25519"
            user_key = t / "alice_ed25519"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ca_key)],
                check=True,
            )
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(user_key)],
                check=True,
            )

            cert = sshca.issue_ssh_certificate(
                ca_private_key_path=ca_key,
                user_public_key_path=Path(f"{user_key}.pub"),
                username="alice.ops@example.eu",
                groups=["platform-admins"],
                principals=["ops", "ubuntu"],
                ttl_seconds=14400,
                serial=42,
            )
            self.assertTrue(Path(cert["cert_path"]).is_file())
            self.assertIn("swirl-user:alice.ops@example.eu", cert["inspection"])
            self.assertIn("ops", cert["inspection"])
            self.assertIn("Serial: 42", cert["inspection"])

            # Non-admin user refused
            with self.assertRaises(sshca.SshCaError):
                sshca.validate_certificate_request(
                    username="bob.sales@example.eu",
                    groups=["sales"],
                    principals=["ops"],
                    ttl_seconds=3600,
                )

            # Overlong TTL (>8h) refused
            with self.assertRaises(sshca.SshCaError):
                sshca.validate_certificate_request(
                    username="alice.ops@example.eu",
                    groups=["jit-admin"],
                    principals=["ops"],
                    ttl_seconds=86400,
                )

            # Root principal refused by default
            with self.assertRaises(sshca.SshCaError):
                sshca.validate_certificate_request(
                    username="alice.ops@example.eu",
                    groups=["platform-admins"],
                    principals=["root"],
                    ttl_seconds=3600,
                )

        sshd_cfg = sshca.render_sshd_ca_config()
        self.assertIn("TrustedUserCAKeys /etc/ssh/swirl_user_ca.pub", sshd_cfg)
        self.assertIn("AuthorizedKeysFile /etc/ssh/emergency_authorized_keys", sshd_cfg)
        self.assertIn("PasswordAuthentication no", sshd_cfg)

        role = sshca.render_vault_ssh_role()
        self.assertEqual(role["max_ttl"], "8h")
        self.assertTrue(role["allow_user_certificates"])

        # sshd_config.d newline injection and Vault SSH wildcard/root roles must be refused
        with self.assertRaises(sshca.SshCaError):
            sshca.render_sshd_ca_config(ca_pub_path="/etc/ssh/ca.pub\nPermitRootLogin yes")
        with self.assertRaises(sshca.SshCaError):
            sshca.render_vault_ssh_role(allowed_users=["*"])
        with self.assertRaises(sshca.SshCaError):
            sshca.render_vault_ssh_role(allowed_users=["root"], default_user="root")
        with self.assertRaises(sshca.SshCaError):
            sshca.validate_certificate_request(
                username="alice.ops@example.eu", groups=["platform-admins"], principals=["ops"], ttl_seconds=True
            )
        # Overlong or inverted Vault SSH role TTLs and flag-like key paths refused
        with self.assertRaises(sshca.SshCaError):
            sshca.render_vault_ssh_role(max_ttl="24h")
        with self.assertRaises(sshca.SshCaError):
            sshca.render_vault_ssh_role(default_ttl="6h", max_ttl="4h")
        with self.assertRaises(sshca.SshCaError):
            sshca.issue_ssh_certificate(
                ca_private_key_path="-oProxyCommand=id", user_public_key_path="u.pub",
                username="alice.ops@example.eu", groups=["platform-admins"], principals=["ops"],
            )
        # String "false" allow_root_principal and bare-string principals/allowed_users refused
        with self.assertRaises(sshca.SshCaError):
            sshca.validate_certificate_request(
                username="alice.ops@example.eu", groups=["platform-admins"], principals=["root"],
                allow_root_principal="false",  # type: ignore[arg-type]
            )
        with self.assertRaises(sshca.SshCaError):
            sshca.validate_certificate_request(
                username="alice.ops@example.eu", groups=["platform-admins"], principals="root",  # type: ignore[arg-type]
            )
        with self.assertRaises(sshca.SshCaError):
            sshca.render_vault_ssh_role(allowed_users="root")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
