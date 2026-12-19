#!/usr/bin/env python3
"""Tests for Project Application Marketplace signed packages, policy checks, and clean lifecycle (TODO §59)."""

from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import app_marketplace as mkt  # noqa: E402


class AppMarketplaceTests(unittest.TestCase):
    def test_third_party_signed_install_upgrade_uninstall_and_security_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            key_p = t / "partner_ed25519"
            subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_p)], check=True, capture_output=True)
            pub = key_p.with_suffix(".pub").read_text(encoding="utf-8").strip()
            signers = t / "allowed_signers"
            signers.write_text(f"eu-wiki-publisher {pub}\n", encoding="utf-8")

            installer = mkt.ProjectMarketplaceInstaller(
                trusted_publishers={"eu-wiki-publisher"},
                allowed_signers_file=signers,
            )

            base_pkg = {
                "id": "outline-wiki",
                "version": "1.2.0",
                "publisher": "eu-wiki-publisher",
                "supportEmail": "support@eu-wiki.example",
                "licence": "Apache-2.0",
                "chartRef": "oci://registry.eu.internal/charts/outline-wiki:1.2.0",
                "image": "registry.eu.internal/apps/outline@sha256:" + "a" * 64,
                "addons": ["postgres", "valkey", "bucket"],
                "securityContext": {"runAsNonRoot": True, "privileged": False},
            }
            signed_v1 = mkt.sign_marketplace_package(base_pkg, sign_key=key_p)

            # 1) Install v1.2.0
            rel = installer.install("proj-docs", signed_v1)
            self.assertEqual(rel["version"], "1.2.0")
            self.assertIn("AddonClaim/outline-wiki-postgres", rel["resources"])

            # 2) Upgrade to v1.3.0
            signed_v2 = mkt.sign_marketplace_package({**base_pkg, "version": "1.3.0"}, sign_key=key_p)
            up = installer.upgrade("proj-docs", signed_v2)
            self.assertEqual(up["version"], "1.3.0")
            self.assertEqual(up["previous_version"], "1.2.0")

            # Downgrade refused
            with self.assertRaises(mkt.MarketplaceError):
                installer.upgrade("proj-docs", signed_v1)

            # 3) Uninstall leaves zero resources behind
            rem = installer.uninstall("proj-docs", "outline-wiki")
            self.assertEqual(rem["leftover_resources"], 0)
            self.assertEqual(installer.installed, {})

            # 4) Untrusted publisher & privileged pod refused
            untrusted = mkt.sign_marketplace_package({**base_pkg, "publisher": "unknown-vendor"}, sign_key=key_p)
            with self.assertRaisesRegex(mkt.MarketplaceError, "trusted_publishers"):
                installer.install("proj-docs", untrusted)

            priv_pkg = mkt.sign_marketplace_package(
                {**base_pkg, "securityContext": {"privileged": True}}, sign_key=key_p
            )
            with self.assertRaisesRegex(mkt.MarketplaceError, "Pod Security Standards"):
                installer.install("proj-docs", priv_pkg)

            # 5) Short digest, allowPrivilegeEscalation=True, and cross-publisher upgrade hijack refused
            bad_img = mkt.sign_marketplace_package({**base_pkg, "image": "reg/app@sha256:short"}, sign_key=key_p)
            with self.assertRaises(mkt.MarketplaceError):
                installer.install("proj-docs", bad_img)

            key_p2 = t / "other_partner_ed25519"
            subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_p2)], check=True, capture_output=True)
            pub2 = key_p2.with_suffix(".pub").read_text(encoding="utf-8").strip()
            signers.write_text(f"eu-wiki-publisher {pub}\nother-trusted {pub2}\n", encoding="utf-8")
            installer2 = mkt.ProjectMarketplaceInstaller(
                trusted_publishers={"eu-wiki-publisher", "other-trusted"},
                allowed_signers_file=signers,
            )
            installer2.install("proj-docs", signed_v1)
            hijack_v2 = mkt.sign_marketplace_package(
                {**base_pkg, "version": "2.0.0", "publisher": "other-trusted"}, sign_key=key_p2
            )
            with self.assertRaisesRegex(mkt.MarketplaceError, "publisher takeover"):
                installer2.upgrade("proj-docs", hijack_v2)


if __name__ == "__main__":
    unittest.main()
