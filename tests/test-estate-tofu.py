#!/usr/bin/env python3
"""Tests for scripts/generate-estate-tofu.py (OpenStack & Apache CloudStack estate modules, TODO §57)."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/generate-estate-tofu.py"


def load_mod():
    spec = importlib.util.spec_from_file_location("generate_estate_tofu", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SAMPLE_SPEC = {
    "clusterName": "eu-prod-01",
    "region": "GRA11",
    "zone": "eu-west-zone1",
    "controlPlaneCount": 3,
    "workerCount": 2,
    "controlPlaneFlavor": "b3-32",
    "workerFlavor": "b3-64",
    "imageName": "Ubuntu 24.04",
    "dataVolumeGiB": 250,
    "privateCidr": "10.250.0.0/20",
    "allowedSshCidrs": ["198.51.100.10/32", "203.0.113.0/28"],
    "storageBackend": "csi",
}


class EstateTofuGeneratorTests(unittest.TestCase):
    def test_same_input_generates_openstack_and_cloudstack_modules_with_balanced_hcl(self):
        with tempfile.TemporaryDirectory() as tmp:
            spec_path = Path(tmp) / "estate.json"
            spec_path.write_text(json.dumps(SAMPLE_SPEC), encoding="utf-8")

            for estate, expected_tokens in (
                ("openstack", [
                    "terraform-provider-openstack/openstack",
                    "openstack_networking_network_v2",
                    "openstack_compute_servergroup_v2",
                    "openstack_blockstorage_volume_v3",
                    "openstack_lb_loadbalancer_v2",
                    'remote_ip_prefix  = "198.51.100.10/32"',
                ]),
                ("cloudstack", [
                    "cloudstack/cloudstack",
                    "cloudstack_vpc",
                    "cloudstack_affinity_group",
                    "cloudstack_disk",
                    "cloudstack_loadbalancer_rule",
                    '"198.51.100.10/32"',
                ]),
            ):
                out_dir = Path(tmp) / estate
                proc = subprocess.run(
                    [sys.executable, str(SCRIPT), str(spec_path), "--estate", estate, "--output", str(out_dir), "--json"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                hcl = (out_dir / "main.tf").read_text(encoding="utf-8")
                self.assertEqual(hcl.count("{"), hcl.count("}"), f"Unbalanced braces in {estate} HCL")
                for token in expected_tokens:
                    self.assertIn(token, hcl)

    def test_rejects_even_control_plane_open_ssh_and_public_private_cidr(self):
        mod = load_mod()
        with self.assertRaises(mod.EstateConfigError):
            mod.validate_spec({**SAMPLE_SPEC, "controlPlaneCount": 2})
        with self.assertRaises(mod.EstateConfigError):
            mod.validate_spec({**SAMPLE_SPEC, "allowedSshCidrs": ["0.0.0.0/0"]})
        with self.assertRaises(mod.EstateConfigError):
            mod.validate_spec({**SAMPLE_SPEC, "privateCidr": "8.8.8.0/24"})
        with self.assertRaises(mod.EstateConfigError):
            mod.validate_spec({**SAMPLE_SPEC, "dataVolumeGiB": 10})
        # Split-world /1 SSH CIDR, loopback/link-local/IPv6 privateCidr, and bool counts refused
        for override in (
            {"allowedSshCidrs": ["0.0.0.0/1", "128.0.0.0/1"]},
            {"privateCidr": "127.0.0.0/8"},
            {"privateCidr": "169.254.0.0/16"},
            {"privateCidr": "fd00::/48"},
            {"controlPlaneCount": True},
            {"workerCount": False},
            {"controlPlaneCount": "three"},
            {"allowedSshCidrs": "198.51.100.10/32"},
        ):
            with self.assertRaises(mod.EstateConfigError, msg=f"Should reject {override}"):
                mod.validate_spec({**SAMPLE_SPEC, **override})

        # HCL2 template interpolation sequences must be escaped in _hcl_str
        self.assertEqual(mod._hcl_str('${file("/etc/passwd")}%{if true}'), '"$${file(\\"/etc/passwd\\")}%%{if true}"')


if __name__ == "__main__":
    unittest.main()
