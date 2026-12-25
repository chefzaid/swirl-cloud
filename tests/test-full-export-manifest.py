#!/usr/bin/env python3
"""Tests for full sovereign installation export manifest builder & offline verifier."""

from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import full_export_manifest as fem  # noqa: E402


class FullExportManifestTest(unittest.TestCase):
    def test_builds_and_verifies_all_11_domains_and_detects_tampering_or_plaintext_vault(self):
        sample_files = [
            ("git_bundles", "git/swirl-cloud.bundle", False),
            ("oci_registry_layout", "oci/index.json", False),
            ("postgres_dumps", "db/platform.pgdump", False),
            ("mongodb_dumps", "db/apps.mongodump", False),
            ("object_storage", "s3/buckets.tar", False),
            ("keycloak_realm", "iam/realm-export.json", False),
            ("vault_kv_encrypted", "secrets/vault-kv.json.age", True),
            ("odoo_db_and_filestore", "corp/odoo-filestore.tar", False),
            ("grafana_dashboards", "obs/dashboards.json", False),
            ("argocd_applications", "gitops/argocd-apps.yaml", False),
            ("reports_and_audit_store", "audit/13m-reports-and-seals.tar", False),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            artifacts = []
            for dom, rel, enc in sample_files:
                p = base / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(f"payload:{dom}\n", encoding="utf-8")
                artifacts.append({"domain": dom, "path": rel, "encrypted_to_customer_key": enc})

            manifest = fem.build_export_manifest(
                export_dir=base,
                installation_id="eu-inst-01",
                artifacts=artifacts,
                exclusions=[{"path": "var/cache/trivy", "reason": "rebuildable vulnerability cache"}],
                customer_key_fingerprint="age1customerfingerprint0001",
            )
            self.assertEqual(manifest["domains_count"], 11)

            ver = fem.verify_export_directory(base)
            self.assertTrue(ver["passed"], msg=ver["failures"])
            self.assertEqual(ver["verified_files"], 11)

            # Tampering with any file breaks offline verification and excludes its domain from verified count
            (base / "db/platform.pgdump").write_text("tampered\n", encoding="utf-8")
            bad = fem.verify_export_directory(base)
            self.assertFalse(bad["passed"])
            self.assertIn("SHA-256 mismatch", bad["failures"][0])
            self.assertEqual(bad["domains_verified"], 10)

            # Symlinked export_dir is rejected by both builder and verifier
            link_base = base.parent / f"{base.name}-link"
            link_base.symlink_to(base)
            try:
                with self.assertRaises(fem.FullExportError):
                    fem.build_export_manifest(
                        export_dir=link_base,
                        installation_id="eu-inst-01",
                        artifacts=artifacts,
                        customer_key_fingerprint="age1customerfingerprint0001",
                    )
                bad_link = fem.verify_export_directory(link_base)
                self.assertFalse(bad_link["passed"])
                self.assertTrue(any("symlinked export directory" in f for f in bad_link["failures"]))
            finally:
                link_base.unlink(missing_ok=True)

            # Plaintext Vault KV export is strictly refused
            (base / "secrets/vault-kv.json").write_text("{}\n", encoding="utf-8")
            bad_artifacts = [
                a if a["domain"] != "vault_kv_encrypted"
                else {"domain": "vault_kv_encrypted", "path": "secrets/vault-kv.json", "encrypted_to_customer_key": True}
                for a in artifacts
            ]
            with self.assertRaises(fem.FullExportError):
                fem.build_export_manifest(
                    export_dir=base,
                    installation_id="eu-inst-01",
                    artifacts=bad_artifacts,
                    customer_key_fingerprint="age1customerfingerprint0001",
                )

            # Path traversal in EXPORT-MANIFEST.json must be rejected by offline verifier
            import json
            mp = base / "EXPORT-MANIFEST.json"
            mdoc = json.loads(mp.read_text(encoding="utf-8"))
            mdoc["files"][0]["path"] = "../../etc/passwd"
            mp.write_text(json.dumps(mdoc), encoding="utf-8")
            bad_trav = fem.verify_export_directory(base)
            self.assertFalse(bad_trav["passed"])
            self.assertTrue(any("Unsafe manifest relative path" in f for f in bad_trav["failures"]))

            # Vault entry claiming encrypted_to_customer_key=False or missing fingerprint must fail
            mdoc_vault = json.loads(mp.read_text(encoding="utf-8"))
            for fentry in mdoc_vault["files"]:
                if fentry["domain"] == "vault_kv_encrypted":
                    fentry["encrypted_to_customer_key"] = False
            mdoc_vault["customer_key_fingerprint"] = ""
            mp.write_text(json.dumps(mdoc_vault), encoding="utf-8")
            bad_vault = fem.verify_export_directory(base)
            self.assertFalse(bad_vault["passed"])
            self.assertTrue(any("customer_key_fingerprint" in f for f in bad_vault["failures"]))
            self.assertTrue(any("Unencrypted Vault" in f for f in bad_vault["failures"]))


if __name__ == "__main__":
    unittest.main()
