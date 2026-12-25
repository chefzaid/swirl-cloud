#!/usr/bin/env python3
"""Tests for EU bare-metal OpenTofu provider modules (OVHcloud & Hetzner, TODO §33)."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import eu_provider_tofu as ept  # noqa: E402

SAMPLE_SSH_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataForSwirlCloudTestingOnly123456 operator@example"


class EuProviderTofuTests(unittest.TestCase):
    def test_ovhcloud_hetzner_and_generic_default_produce_secret_free_eu_tfvars(self):
        gen = ept.build_provider_tfvars(provider="generic", cluster_name="swirl-lab", region="eu-on-premise", ssh_public_key="")
        self.assertIsNone(gen["module_path"])

        ovh = ept.build_provider_tfvars(
            provider="ovhcloud",
            cluster_name="swirl-prod",
            region="GRA11",
            ssh_public_key=SAMPLE_SSH_KEY,
            service_name="1234567890abcdef",
        )
        self.assertEqual(ovh["module_path"], "opentofu/providers/ovhcloud")
        self.assertIn("OVH_APPLICATION_SECRET", ovh["required_env_vars"])
        self.assertNotIn("OVH_APPLICATION_SECRET", ovh["tfvars"])

        hetz = ept.build_provider_tfvars(
            provider="hetzner",
            cluster_name="swirl-ha",
            region="fsn1",
            node_count=3,
            ssh_public_key=SAMPLE_SSH_KEY,
            ssh_allowed_cidrs=["198.51.100.10/32"],
        )
        self.assertEqual(hetz["module_path"], "opentofu/providers/hetzner")
        self.assertEqual(hetz["tfvars"]["node_count"], 3)
        self.assertEqual(hetz["required_env_vars"], ["HCLOUD_TOKEN"])

    def test_refuses_non_eu_regions_bad_ssh_key_and_public_private_cidr(self):
        # Non-EU Hetzner location (Ashburn US) refused
        with self.assertRaises(ept.EuProviderError):
            ept.build_provider_tfvars(
                provider="hetzner", cluster_name="swirl-us", region="ash",
                ssh_public_key=SAMPLE_SSH_KEY, ssh_allowed_cidrs=["198.51.100.10/32"],
            )
        # Non-EU OVHcloud region (Beauharnois Canada) refused
        with self.assertRaises(ept.EuProviderError):
            ept.build_provider_tfvars(
                provider="ovhcloud", cluster_name="swirl-ca", region="BHS5",
                ssh_public_key=SAMPLE_SSH_KEY, service_name="abc",
            )
        # Missing SSH allowed CIDRs on Hetzner refused
        with self.assertRaises(ept.EuProviderError):
            ept.build_provider_tfvars(
                provider="hetzner", cluster_name="swirl-ha", region="fsn1",
                ssh_public_key=SAMPLE_SSH_KEY, ssh_allowed_cidrs=[],
            )
        # Public CIDR rejected for private network
        with self.assertRaises(ept.EuProviderError):
            ept.build_provider_tfvars(
                provider="hetzner", cluster_name="swirl-ha", region="fsn1",
                private_cidr="8.8.8.0/24", ssh_public_key=SAMPLE_SSH_KEY, ssh_allowed_cidrs=["198.51.100.10/32"],
            )
        # Wildcard 0.0.0.0/0 or split-world /1 SSH, bare string CIDRs, loopback private_cidr, newline in SSH key, and bool node_count refused
        for bad_cidrs in (["0.0.0.0/0"], ["0.0.0.0/1"], "198.51.100.10/32"):
            with self.assertRaises(ept.EuProviderError, msg=f"Should reject {bad_cidrs!r}"):
                ept.build_provider_tfvars(
                    provider="hetzner", cluster_name="swirl-ha", region="fsn1",
                    ssh_public_key=SAMPLE_SSH_KEY, ssh_allowed_cidrs=bad_cidrs,
                )
        with self.assertRaises(ept.EuProviderError):
            ept.build_provider_tfvars(
                provider="hetzner", cluster_name="swirl-ha", region="fsn1",
                private_cidr="127.0.0.0/24", ssh_public_key=SAMPLE_SSH_KEY, ssh_allowed_cidrs=["198.51.100.10/32"],
            )
        with self.assertRaises(ept.EuProviderError):
            ept.build_provider_tfvars(
                provider="hetzner", cluster_name="swirl-ha", region="fsn1",
                node_count=True, ssh_public_key=SAMPLE_SSH_KEY, ssh_allowed_cidrs=["198.51.100.10/32"],
            )
        with self.assertRaises(ept.EuProviderError):
            ept.build_provider_tfvars(
                provider="hetzner", cluster_name="swirl-ha", region="fsn1",
                ssh_public_key=SAMPLE_SSH_KEY + "\nsecond-line", ssh_allowed_cidrs=["198.51.100.10/32"],
            )
        # OVHcloud /25 CIDR cannot hold .10-.250 DHCP pool; trailing hyphen cluster_name and float node_count refused
        with self.assertRaises(ept.EuProviderError):
            ept.build_provider_tfvars(
                provider="ovhcloud", cluster_name="swirl-prod", region="GRA11",
                private_cidr="10.20.0.0/25", ssh_public_key=SAMPLE_SSH_KEY, service_name="abc",
            )
        with self.assertRaises(ept.EuProviderError):
            ept.build_provider_tfvars(
                provider="hetzner", cluster_name="swirl-ha-", region="fsn1",
                ssh_public_key=SAMPLE_SSH_KEY, ssh_allowed_cidrs=["198.51.100.10/32"],
            )
        with self.assertRaises(ept.EuProviderError):
            ept.build_provider_tfvars(
                provider="hetzner", cluster_name="swirl-ha", region="fsn1",
                node_count=1.5, ssh_public_key=SAMPLE_SSH_KEY, ssh_allowed_cidrs=["198.51.100.10/32"],
            )

    def test_hcl_modules_have_balanced_braces_eu_validations_and_key_only_ssh(self):
        for prov in ("ovhcloud", "hetzner"):
            mod_dir = ROOT / "opentofu/providers" / prov
            main_tf = (mod_dir / "main.tf").read_text(encoding="utf-8")
            vars_tf = (mod_dir / "variables.tf").read_text(encoding="utf-8")
            for content in (main_tf, vars_tf):
                self.assertEqual(content.count("{"), content.count("}"), f"Unbalanced braces in {prov}")
            self.assertIn("validation {", vars_tf)
            self.assertIn("ssh_public_key", vars_tf)


if __name__ == "__main__":
    unittest.main()
