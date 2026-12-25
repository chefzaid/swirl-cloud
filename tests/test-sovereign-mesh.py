#!/usr/bin/env python3
"""Tests for sovereign WireGuard node mesh and NetBird Keycloak staff VPN compiler (TODO §33, §45 / ADR 0073)."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import sovereign_mesh as sm  # noqa: E402

KEY_A = "A" * 43 + "="
KEY_B = "B" * 43 + "="
KEY_C = "C" * 43 + "="


class SovereignMeshTests(unittest.TestCase):
    def test_compiles_secret_free_three_node_wireguard_mesh_and_flannel_wireguard_native(self):
        mesh = sm.compile_wireguard_node_mesh([
            {"name": "cp-01", "endpoint_ip": "10.20.0.11", "mesh_ip": "100.64.200.1", "public_key": KEY_A},
            {"name": "cp-02", "endpoint_ip": "10.20.0.12", "mesh_ip": "100.64.200.2", "public_key": KEY_B},
            {"name": "cp-03", "endpoint_ip": "10.20.0.13", "mesh_ip": "100.64.200.3", "public_key": KEY_C},
        ])
        self.assertEqual(mesh["transport"], "wireguard")
        self.assertIn("--flannel-backend=wireguard-native", mesh["k3s_flannel_args"])
        self.assertEqual(set(mesh["node_configs"]), {"cp-01", "cp-02", "cp-03"})

        cp1 = mesh["node_configs"]["cp-01"]
        self.assertIn("PostUp = wg set %i private-key /etc/wireguard/private.key", cp1)
        self.assertNotIn("PrivateKey =", cp1)
        self.assertNotIn(KEY_A, cp1)
        self.assertIn(KEY_B, cp1)
        self.assertIn(KEY_C, cp1)

    def test_netbird_split_tunnel_acl_and_rejects_bad_keys_or_public_cidrs(self):
        acl = sm.compile_netbird_staff_acl(private_apps_cidr="10.43.0.0/16", admin_cidr="10.20.0.0/24")
        self.assertTrue(acl["split_tunnel"])
        self.assertEqual(acl["identity_provider"], "keycloak-oidc")
        self.assertEqual([p["source_keycloak_group"] for p in acl["policies"]], ["access-vpn", "platform-admins"])

        with self.assertRaises(sm.SovereignMeshError):
            sm.compile_netbird_staff_acl(private_apps_cidr="8.8.8.0/24", admin_cidr="10.20.0.0/24")
        with self.assertRaises(sm.SovereignMeshError):
            sm.compile_wireguard_node_mesh([
                {"name": "cp-01", "endpoint_ip": "10.20.0.11", "mesh_ip": "100.64.200.1", "public_key": "not-a-wg-key"},
                {"name": "cp-02", "endpoint_ip": "10.20.0.12", "mesh_ip": "100.64.200.2", "public_key": KEY_B},
            ])
        # Loopback / link-local CIDRs and network/broadcast mesh IPs refused
        with self.assertRaises(sm.SovereignMeshError):
            sm.compile_netbird_staff_acl(private_apps_cidr="127.0.0.0/24", admin_cidr="10.20.0.0/24")
        with self.assertRaises(sm.SovereignMeshError):
            sm.compile_wireguard_node_mesh(
                [
                    {"name": "cp-01", "endpoint_ip": "10.20.0.11", "mesh_ip": "127.0.0.1", "public_key": KEY_A},
                    {"name": "cp-02", "endpoint_ip": "10.20.0.12", "mesh_ip": "127.0.0.2", "public_key": KEY_B},
                ],
                mesh_cidr="127.0.0.0/24",
            )
        with self.assertRaises(sm.SovereignMeshError):
            sm.compile_wireguard_node_mesh([
                {"name": "cp-01", "endpoint_ip": "127.0.0.1", "mesh_ip": "100.64.200.1", "public_key": KEY_A},
                {"name": "cp-02", "endpoint_ip": "10.20.0.12", "mesh_ip": "100.64.200.2", "public_key": KEY_B},
            ])
        with self.assertRaises(sm.SovereignMeshError):
            sm.compile_wireguard_node_mesh([
                {"name": "cp-01", "endpoint_ip": "10.20.0.11", "mesh_ip": "100.64.200.0", "public_key": KEY_A},
                {"name": "cp-02", "endpoint_ip": "10.20.0.12", "mesh_ip": "100.64.200.2", "public_key": KEY_B},
            ])
        # IPv6 endpoints must be bracketed in WireGuard Endpoint= lines
        v6 = sm.compile_wireguard_node_mesh([
            {"name": "cp-01", "endpoint_ip": "2001:db8::1", "mesh_ip": "100.64.200.1", "public_key": KEY_A},
            {"name": "cp-02", "endpoint_ip": "2001:db8::2", "mesh_ip": "100.64.200.2", "public_key": KEY_B},
        ])
        self.assertIn("Endpoint = [2001:db8::2]:51820", v6["node_configs"]["cp-01"])
        # Malformed CIDR/IP strings raise SovereignMeshError rather than raw ValueError
        with self.assertRaises(sm.SovereignMeshError):
            sm.compile_netbird_staff_acl(private_apps_cidr="not-a-cidr", admin_cidr="10.20.0.0/24")
        with self.assertRaises(sm.SovereignMeshError):
            sm.compile_wireguard_node_mesh([
                {"name": "cp-01", "endpoint_ip": "not-an-ip", "mesh_ip": "100.64.200.1", "public_key": KEY_A},
                {"name": "cp-02", "endpoint_ip": "10.20.0.12", "mesh_ip": "100.64.200.2", "public_key": KEY_B},
            ])


if __name__ == "__main__":
    unittest.main()
