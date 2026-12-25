#!/usr/bin/env python3
"""Tests for signed EU update feed & CRA Annex I security-patch policy (TODO §32)."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from update_feed import (  # noqa: E402
    UpdateReleaseEntry,
    build_signed_update_feed,
    decide_update_action,
    verify_update_feed,
)

H1 = "a" * 64
H2 = "b" * 64


class UpdateFeedTests(unittest.TestCase):
    def test_signs_verifies_offline_and_rejects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            key = p / "feed_ed25519"
            subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key)], check=True, capture_output=True)
            pub = Path(f"{key}.pub").read_text(encoding="utf-8").strip()
            allowed = p / "allowed_signers"
            allowed.write_text(f"release-feed@swirl-cloud {pub}\n", encoding="utf-8")

            res = build_signed_update_feed(
                feed_url="https://updates.example.eu/stable/feed.json",
                hosting_country="FR",
                releases=[
                    UpdateReleaseEntry(
                        version="v2.0.2",
                        release_type="security",
                        published_at="2026-12-13T10:00:00Z",
                        support_until="2031-12-13T10:00:00Z",
                        bundle_sha256=H1,
                        vex_sha256=H2,
                        trivy_db_sha256=H1,
                    ),
                    UpdateReleaseEntry(
                        version="v2.1.0",
                        release_type="feature",
                        published_at="2026-12-13T12:00:00Z",
                        support_until="2031-12-13T12:00:00Z",
                        bundle_sha256=H2,
                        vex_sha256=H1,
                    ),
                ],
                output_dir=p / "feed",
                signing_key_path=key,
            )
            verified = verify_update_feed(
                feed_path=res["feedPath"],
                signature_path=res["signaturePath"],
                allowed_signers_path=allowed,
            )
            self.assertEqual(len(verified["releases"]), 2)
            self.assertEqual(verified["hostingCountry"], "FR")

            # Tampering is refused
            Path(res["feedPath"]).write_text('{"tampered":true}\n', encoding="utf-8")
            with self.assertRaises(PermissionError):
                verify_update_feed(
                    feed_path=res["feedPath"],
                    signature_path=res["signaturePath"],
                    allowed_signers_path=allowed,
                )

    def test_enforces_eu_hosting_and_cra_free_security_updates(self) -> None:
        with self.assertRaises(ValueError):
            UpdateReleaseEntry(
                version="v2.0.2",
                release_type="security",
                published_at="2026-12-13T10:00:00Z",
                support_until="2031-12-13T10:00:00Z",
                bundle_sha256=H1,
                vex_sha256=H2,
                free_of_charge=False,
            ).validate()

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                build_signed_update_feed(
                    feed_url="https://updates.example.com/feed.json",
                    hosting_country="US",
                    releases=[],
                    output_dir=tmp,
                    signing_key_path=Path(tmp) / "missing",
                )

    def test_cra_security_auto_apply_opt_out_postpone_and_feature_gate(self) -> None:
        sec = {"version": "v2.0.2", "releaseType": "security"}
        feat = {"version": "v2.1.0", "releaseType": "feature"}
        self.assertEqual(
            decide_update_action(release=sec, in_maintenance_window=True)["action"],
            "auto-apply-with-rollback-guard",
        )
        self.assertEqual(
            decide_update_action(release=sec, in_maintenance_window=False)["action"],
            "defer-to-maintenance-window",
        )
        self.assertEqual(
            decide_update_action(release=sec, in_maintenance_window=True, auto_security_updates_enabled=False)["action"],
            "notify-opted-out",
        )
        self.assertEqual(
            decide_update_action(
                release=sec,
                in_maintenance_window=True,
                postponed_until="2026-12-20T00:00:00Z",
                now_iso="2026-12-13T22:00:00Z",
            )["action"],
            "postponed",
        )
        self.assertEqual(
            decide_update_action(release=feat, in_maintenance_window=True)["action"],
            "await-admin-approval",
        )
        # Timezone-aware postpone comparison: 2026-12-20T01:00:00+02:00 == 2026-12-19T23:00:00Z < 2026-12-20T00:00:00Z
        self.assertEqual(
            decide_update_action(
                release=sec,
                in_maintenance_window=True,
                postponed_until="2026-12-20T01:00:00+02:00",
                now_iso="2026-12-20T00:00:00Z",
            )["action"],
            "auto-apply-with-rollback-guard",
        )
        # Unknown releaseType and string "false" booleans must fail closed
        with self.assertRaises(ValueError):
            decide_update_action(release={"version": "v2.0.3", "releaseType": "breaking"}, in_maintenance_window=True)
        self.assertEqual(
            decide_update_action(
                release=sec,
                in_maintenance_window="false",  # type: ignore[arg-type]
            )["action"],
            "defer-to-maintenance-window",
        )

    def test_rejects_ssrf_feed_url_and_ssh_keygen_flag_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            rel = UpdateReleaseEntry(
                version="v2.0.2", release_type="security",
                published_at="2026-12-13T10:00:00Z", support_until="2031-12-13T10:00:00Z",
                bundle_sha256=H1, vex_sha256=H2,
            )
            with self.assertRaises(ValueError):
                build_signed_update_feed(
                    feed_url="https://127.0.0.1/feed.json",
                    hosting_country="FR",
                    releases=[rel],
                    output_dir=p / "feed",
                    signing_key_path=p / "key",
                )
            with self.assertRaises(ValueError):
                build_signed_update_feed(
                    feed_url="https://updates.example.eu/feed.json",
                    hosting_country="FR",
                    releases=[rel],
                    output_dir=p / "feed",
                    signing_key_path=p / "key",
                    namespace="-oProxyCommand=id",
                )
            with self.assertRaises(ValueError):
                verify_update_feed(
                    feed_path=p / "feed.json",
                    signature_path=p / "feed.json.sig",
                    allowed_signers_path=p / "allowed",
                    identity="-f",
                )
            with self.assertRaises(ValueError):
                build_signed_update_feed(
                    feed_url="https://updates.example.eu/feed.json",
                    hosting_country="FR",
                    releases=[rel],
                    output_dir=p / "feed2",
                    signing_key_path="-oProxyCommand=id",
                )
            sym_dir = p / "feed-sym"
            sym_dir.mkdir()
            outside = p / "outside.json"
            outside.write_text("keep", encoding="utf-8")
            (sym_dir / "feed.json").symlink_to(outside)
            with self.assertRaises(ValueError):
                build_signed_update_feed(
                    feed_url="https://updates.example.eu/feed.json",
                    hosting_country="FR",
                    releases=[rel],
                    output_dir=sym_dir,
                    signing_key_path=p / "key",
                )
            self.assertEqual(outside.read_text(encoding="utf-8"), "keep")

            # Symlinked output_dir and symlinked feed.json.sig must also be refused
            real_out = p / "real-out"
            real_out.mkdir()
            link_out = p / "link-out"
            link_out.symlink_to(real_out)
            with self.assertRaises(ValueError):
                build_signed_update_feed(
                    feed_url="https://updates.example.eu/feed.json",
                    hosting_country="FR",
                    releases=[rel],
                    output_dir=link_out,
                    signing_key_path=p / "key",
                )
            sig_sym_dir = p / "sig-sym"
            sig_sym_dir.mkdir()
            (sig_sym_dir / "feed.json.sig").symlink_to(outside)
            with self.assertRaises(ValueError):
                build_signed_update_feed(
                    feed_url="https://updates.example.eu/feed.json",
                    hosting_country="FR",
                    releases=[rel],
                    output_dir=sig_sym_dir,
                    signing_key_path=p / "key",
                )
            self.assertEqual(outside.read_text(encoding="utf-8"), "keep")
            with self.assertRaises(ValueError):
                decide_update_action(release={"releaseType": "security"}, in_maintenance_window=True)


if __name__ == "__main__":
    unittest.main()
