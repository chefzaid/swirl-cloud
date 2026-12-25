#!/usr/bin/env python3
"""Tests for air-gapped whole-lifecycle transfer bundles and SOVEREIGNTY_MODE=airgap manifest gate (TODO §59)."""

from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import edge_airgap_bundle as airgap  # noqa: E402


class EdgeAirgapBundleTests(unittest.TestCase):
    def test_signed_7_feed_bundle_build_verify_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            art = t / "artifacts"
            art.mkdir()
            feeds = {}
            for name in sorted(airgap.REQUIRED_FEED_TYPES):
                f = art / f"{name}.tar.gz"
                f.write_bytes(f"payload-{name}-v1.4.0".encode("utf-8"))
                feeds[name] = f

            key_path = t / "airgap_ed25519"
            subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path)], check=True, capture_output=True)
            pub = (key_path.with_suffix(".pub")).read_text(encoding="utf-8").strip()
            signers = t / "allowed_signers"
            signers.write_text(f"swirl-cloud-airgap {pub}\n", encoding="utf-8")

            built = airgap.build_airgap_transfer_bundle(
                release_version="v1.4.0",
                bundle_dir=t / "bundle",
                feeds=feeds,
                local_registry="registry.airgap.internal",
                local_ntp_server="ntp.airgap.internal",
                sign_key=key_path,
            )

            ok, errs = airgap.verify_airgap_transfer_bundle(
                manifest_path=built["manifestPath"],
                artifacts_dir=art,
                allowed_signers_file=signers,
            )
            self.assertTrue(ok, errs)

            # Tamper with Trivy DB artifact -> immediately rejected
            (art / "trivy-db.tar.gz").write_bytes(b"corrupted-trivy-db")
            ok2, errs2 = airgap.verify_airgap_transfer_bundle(
                manifest_path=built["manifestPath"],
                artifacts_dir=art,
                allowed_signers_file=signers,
            )
            self.assertFalse(ok2)
            self.assertTrue(any("trivy-db" in e for e in errs2))

            # Path traversal in AIRGAP_BUNDLE_MANIFEST.json filename must be rejected
            import json
            mpath = pathlib.Path(built["manifestPath"])
            mdoc = json.loads(mpath.read_text(encoding="utf-8"))
            mdoc["feeds"]["trivy-db"]["filename"] = "../../etc/passwd"
            mpath.write_text(json.dumps(mdoc), encoding="utf-8")
            ok3, errs3 = airgap.verify_airgap_transfer_bundle(manifest_path=mpath, artifacts_dir=art)
            self.assertFalse(ok3)
            self.assertTrue(any("Invalid feed filename" in e for e in errs3))

            # Malformed JSON or non-object JSON manifest must return (False, errors) instead of raising
            bad_json = t / "bad.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            ok4, errs4 = airgap.verify_airgap_transfer_bundle(manifest_path=bad_json, artifacts_dir=art)
            self.assertFalse(ok4)
            self.assertTrue(any("malformed JSON" in e for e in errs4))

            list_json = t / "list.json"
            list_json.write_text("[]", encoding="utf-8")
            ok5, errs5 = airgap.verify_airgap_transfer_bundle(manifest_path=list_json, artifacts_dir=art)
            self.assertFalse(ok5)
            self.assertTrue(any("JSON object" in e for e in errs5))

            # Symlinked bundle_dir and symlinked artifacts_dir must be refused
            sym_bundle = t / "sym-bundle"
            sym_bundle.symlink_to(t / "bundle")
            with self.assertRaises(airgap.AirgapError):
                airgap.build_airgap_transfer_bundle(
                    release_version="v1.4.0",
                    bundle_dir=sym_bundle,
                    feeds=feeds,
                    local_registry="registry.airgap.internal",
                    local_ntp_server="ntp.airgap.internal",
                )
            sym_art = t / "sym-art"
            sym_art.symlink_to(art)
            ok6, errs6 = airgap.verify_airgap_transfer_bundle(manifest_path=mpath, artifacts_dir=sym_art)
            self.assertFalse(ok6)
            self.assertTrue(any("Artifacts directory" in e for e in errs6))

    def test_airgap_manifest_gate_blocks_public_registries_and_external_domains(self) -> None:
        good_doc = {
            "kind": "Deployment",
            "metadata": {"name": "api"},
            "spec": {
                "template": {
                    "spec": {
                        "containers": [
                            {"name": "app", "image": "registry.airgap.internal/swirl/api@sha256:" + "a" * 64}
                        ]
                    }
                }
            },
        }
        ok, errs = airgap.verify_airgap_manifests([good_doc], local_registry="registry.airgap.internal")
        self.assertTrue(ok, errs)

        bad_doc = {
            "kind": "Deployment",
            "metadata": {"name": "leaky-app"},
            "spec": {
                "template": {
                    "spec": {
                        "containers": [
                            {
                                "name": "app",
                                "image": "docker.io/library/nginx:latest",
                                "env": [{"name": "API", "value": "https://api.cloudflare.com/client/v4"}],
                            }
                        ]
                    }
                }
            },
        }
        ok_bad, errs_bad = airgap.verify_airgap_manifests([bad_doc], local_registry="registry.airgap.internal")
        self.assertFalse(ok_bad)
        self.assertGreaterEqual(len(errs_bad), 3)

        # Short @sha256 digest and public local_registry must be refused
        short_doc = {
            "kind": "Deployment",
            "metadata": {"name": "short-digest"},
            "spec": {"containers": [{"name": "a", "image": "registry.airgap.internal/app@sha256:1234"}]},
        }
        ok_short, errs_short = airgap.verify_airgap_manifests([short_doc], local_registry="registry.airgap.internal")
        self.assertFalse(ok_short)
        self.assertTrue(any("64-hex" in e for e in errs_short))

        ok_pub, _ = airgap.verify_airgap_manifests([good_doc], local_registry="docker.io")
        self.assertFalse(ok_pub)


if __name__ == "__main__":
    unittest.main()
