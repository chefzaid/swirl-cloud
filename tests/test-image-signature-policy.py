#!/usr/bin/env python3
"""Tests for Cosign image signing and sovereign ClusterImagePolicy compiler (TODO §36)."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import image_signature_policy as isp  # noqa: E402

SAMPLE_PUB_PEM = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA0000000000000000000000000000000000000000000=\n-----END PUBLIC KEY-----"
SAMPLE_IMG = "registry.example.internal/team/shop@sha256:" + "a" * 64


class ImageSignaturePolicyTests(unittest.TestCase):
    def test_compiles_sovereign_cluster_image_policy_and_verify_command(self):
        pol = isp.compile_cluster_image_policy(
            registry_host="registry.example.internal",
            public_key_pem=SAMPLE_PUB_PEM,
            environments=["uat", "prod"],
            mode="enforce",
        )
        self.assertEqual(pol["kind"], "ClusterImagePolicy")
        self.assertEqual(pol["spec"]["mode"], "enforce")
        self.assertEqual(pol["spec"]["images"], [{"glob": "registry.example.internal/**"}])
        auth = pol["spec"]["authorities"][0]
        self.assertIsNone(auth["tlog"])
        self.assertIn("BEGIN PUBLIC KEY", auth["key"]["data"])

        cmd = isp.build_cosign_verify_command(image_ref=SAMPLE_IMG, public_key_path="/etc/swirl-cloud/cosign.pub")
        self.assertIn("--insecure-ignore-tlog", cmd)
        self.assertIn(SAMPLE_IMG, cmd)

    def test_refuses_private_key_mutable_tag_or_invalid_mode(self):
        fake_priv = "-----BEGIN " + "PRIVATE KEY-----\nabc\n-----END " + "PRIVATE KEY-----"
        with self.assertRaises(isp.ImageSignaturePolicyError):
            isp.compile_cluster_image_policy(
                registry_host="registry.example.internal",
                public_key_pem=fake_priv,
            )
        with self.assertRaises(isp.ImageSignaturePolicyError):
            isp.build_cosign_verify_command(image_ref="registry.example.internal/team/shop:1.0.0", public_key_path="k.pub")
        with self.assertRaises(isp.ImageSignaturePolicyError):
            isp.compile_cluster_image_policy(
                registry_host="registry.example.internal",
                public_key_pem=SAMPLE_PUB_PEM,
                mode="allow-unsigned",
            )
        with self.assertRaises(isp.ImageSignaturePolicyError):
            isp.build_cosign_verify_command(image_ref=SAMPLE_IMG, public_key_path="--allow-insecure-registry")


if __name__ == "__main__":
    unittest.main()
