#!/usr/bin/env python3
"""Offline tests for the full 11-domain sovereign export runner (scripts/export-platform.py)."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("export_platform", ROOT / "scripts/export-platform.py")
export_platform = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(export_platform)


class ExportPlatformTests(unittest.TestCase):
    def test_full_11_domain_export_encrypts_vault_and_verifies_offline(self) -> None:
        def fake_runner(cmd, *, input_bytes=None, timeout=120):
            joined = " ".join(cmd)
            if "applications.argoproj.io" in joined:
                return 0, json.dumps({"items": [{"metadata": {"name": "swirl-cloud"}}]}).encode(), b""
            if "get configmap" in joined:
                return 0, json.dumps({"items": [{"metadata": {"name": "grafana-dashboards", "labels": {"grafana_dashboard": "1"}}, "data": {"overview.json": "{}"}}]}).encode(), b""
            if "pg_dumpall" in joined:
                return 0, b"-- PostgreSQL dump\nCREATE DATABASE app;\n", b""
            if "mongodump" in joined:
                self.assertIn("--config=/dev/fd/3", joined)
                self.assertNotIn(" -p ", joined)
                import gzip
                return 0, gzip.compress(b"mongo-archive-bytes"), b""
            if "pg_dump -Fc" in joined:
                return 0, b"PGDMP-ODOO-BYTES", b""
            if "git -C" in joined and "bundle create" in joined:
                Path(cmd[-2]).write_bytes(b"# v2 git bundle\n")
                return 0, b"", b""
            if "get pods -A" in joined:
                return 0, json.dumps({"items": [{"status": {"containerStatuses": [{"imageID": "docker.io/library/postgres@sha256:abc"}]}}]}).encode(), b""
            if "backupvolumes.longhorn.io" in joined:
                return 0, json.dumps({"items": [{"metadata": {"name": "pvc-1"}, "status": {"lastBackupName": "backup-1"}}]}).encode(), b""
            if "externalsecrets.external-secrets.io" in joined:
                return 0, json.dumps({"items": [{"metadata": {"namespace": "infra", "name": "es-1"}, "spec": {"target": {"name": "s1"}, "data": [{"remoteRef": {"key": "infra/postgres"}}]}}]}).encode(), b""
            if "cloud_pg_schema" in joined:
                return 0, b"BEGIN;\nCREATE TABLE IF NOT EXISTS audit_events (id TEXT PRIMARY KEY);\nCOMMIT;\n", b""
            return 0, b"{}", b""

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            key_file = td / "customer.key"
            key_file.write_text("sovereign-customer-passphrase-2026\n", encoding="utf-8")
            out_dir = td / "export"

            res = export_platform.run_sovereign_export(
                output_dir=out_dir,
                passphrase_file=key_file,
                installation_id="test-cluster",
                runner=fake_runner,
            )
            self.assertTrue(res["verification"]["passed"], res)
            self.assertEqual(res["domains_count"], 11)
            self.assertEqual(res["verification"]["domains_verified"], 11)
            import gzip
            cp_sql = gzip.decompress((out_dir / "reports_and_audit_store/control-plane-state.sql.gz").read_bytes()).decode("utf-8")
            self.assertIn("CREATE TABLE IF NOT EXISTS audit_events", cp_sql)

            # Vault export and DB dumps MUST be owner-only (0600) and encrypted ciphertext
            self.assertEqual(oct((out_dir / "postgres_dumps/postgres-all.sql.gz").stat().st_mode & 0o777), "0o600")
            self.assertEqual(oct((out_dir / "vault_kv_encrypted/vault-kv.json.enc").stat().st_mode & 0o777), "0o600")
            enc_bytes = (out_dir / "vault_kv_encrypted/vault-kv.json.enc").read_bytes()
            self.assertTrue(enc_bytes.startswith(b"Salted__"))
            self.assertNotIn(b"infra/postgres", enc_bytes)

            # Decrypt with openssl using the customer passphrase and verify original JSON recovers
            r_fd, w_fd = os.pipe()
            os.write(w_fd, b"sovereign-customer-passphrase-2026\n")
            os.close(w_fd)
            try:
                dec = subprocess.run(
                    ["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-pass", f"fd:{r_fd}", "-in", str(out_dir / "vault_kv_encrypted/vault-kv.json.enc")],
                    capture_output=True, pass_fds=(r_fd,), check=True,
                )
            finally:
                os.close(r_fd)
            parsed = json.loads(dec.stdout.decode("utf-8"))
            self.assertEqual(parsed["externalSecretsInventory"][0]["vaultKeys"], ["infra/postgres"])

            # Tampering with any exported file MUST fail offline verification
            (out_dir / "argocd_applications/applications.json").write_text('{"tampered": true}\n', encoding="utf-8")
            rc_fail = export_platform.main(["--verify-only", str(out_dir)])
            self.assertEqual(rc_fail, 1)

    def test_short_passphrase_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            short_key = td / "short.key"
            short_key.write_text("too-short\n", encoding="utf-8")
            with self.assertRaises(export_platform.ExportRunnerError):
                export_platform.run_sovereign_export(output_dir=td / "out", passphrase_file=short_key)
            # CLI main() must return 1 cleanly instead of raising an unhandled traceback
            rc = export_platform.main(["--output", str(td / "out"), "--passphrase-file", str(short_key)])
            self.assertEqual(rc, 1)

    def test_uses_cnpg_primary_pod_when_postgres_ha_active_and_rejects_symlink_output(self) -> None:
        seen_pg_targets = []

        def fake_ha_runner(cmd, *, input_bytes=None, timeout=120):
            joined = " ".join(cmd)
            if "cnpg.io/cluster=postgres-ha,role=primary" in joined:
                return 0, b"pod/postgres-ha-2\n", b""
            if "pg_dumpall" in joined or "pg_dump -Fc" in joined:
                seen_pg_targets.append(cmd[cmd.index("exec") + 1])
                return 0, b"PGDMP", b""
            if "git -C" in joined and "bundle create" in joined:
                Path(cmd[-2]).write_bytes(b"# bundle\n")
                return 0, b"", b""
            return 0, b"{}", b""

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            key_file = td / "customer.key"
            key_file.write_text("sovereign-customer-passphrase-2026\n", encoding="utf-8")
            res = export_platform.run_sovereign_export(
                output_dir=td / "export-ha",
                passphrase_file=key_file,
                runner=fake_ha_runner,
            )
            self.assertTrue(res["verification"]["passed"])
            self.assertEqual(seen_pg_targets, ["pod/postgres-ha-2", "pod/postgres-ha-2"])

            real_dir = td / "real"
            real_dir.mkdir()
            link_dir = td / "link"
            link_dir.symlink_to(real_dir)
            with self.assertRaises(export_platform.ExportRunnerError):
                export_platform.run_sovereign_export(output_dir=link_dir, passphrase_file=key_file, runner=fake_ha_runner)
            link_key = td / "key.link"
            link_key.symlink_to(key_file)
            with self.assertRaises(export_platform.ExportRunnerError):
                export_platform.run_sovereign_export(output_dir=td / "out-symkey", passphrase_file=link_key, runner=fake_ha_runner)


if __name__ == "__main__":
    unittest.main()
