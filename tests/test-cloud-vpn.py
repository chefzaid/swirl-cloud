#!/usr/bin/env python3
"""Tests for per-project WireGuard site-to-site VPN gateway compiler (scripts/lib/cloud_vpn.py)."""

import base64
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_vpn  # noqa: E402


def _fake_wg_key(seed_byte: int) -> str:
    return base64.b64encode(bytes([seed_byte]) * 32).decode("ascii")


class CloudVpnTest(unittest.TestCase):
    def test_renders_hardened_vpn_manifests_with_vault_external_secret_and_zero_plaintext_keys(self):
        local_pk = _fake_wg_key(11)
        peer_pk = _fake_wg_key(22)
        manifests = cloud_vpn.render_site_to_site_vpn(
            org="acme",
            project="core-api",
            name="paris-hq",
            project_cidr="10.80.0.0/20",
            remote_cidrs=["192.168.10.0/24", "192.168.20.0/24"],
            peer_public_key=peer_pk,
            peer_endpoint="vpn.office.example:51820",
            local_public_key=local_pk,
        )
        self.assertEqual(
            [m["kind"] for m in manifests],
            ["ExternalSecret", "ConfigMap", "Deployment", "Service", "NetworkPolicy"],
        )
        ext_secret, cm, deploy, svc, netpol = manifests
        self.assertEqual(ext_secret["metadata"]["namespace"], "tenant-acme-core-api")
        self.assertEqual(
            ext_secret["spec"]["data"][0]["remoteRef"]["key"],
            "cloud/acme/core-api/vpn/paris-hq/v1",
        )
        wg_tmpl = cm["data"]["wg0.conf.tmpl"]
        self.assertIn("PrivateKey = ${WG_PRIVATE_KEY}", wg_tmpl)
        self.assertIn("PresharedKey = ${WG_PRESHARED_KEY}", wg_tmpl)
        self.assertIn("MTU = 1420", wg_tmpl)
        self.assertIn("PersistentKeepalive = 25", wg_tmpl)
        self.assertIn("192.168.10.0/24", wg_tmpl)

        container = deploy["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(container["securityContext"]["capabilities"]["add"], ["NET_ADMIN"])
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
        self.assertFalse(container["securityContext"]["allowPrivilegeEscalation"])
        self.assertEqual(svc["spec"]["ports"][0]["protocol"], "UDP")
        self.assertEqual(netpol["spec"]["policyTypes"], ["Ingress", "Egress"])

        serialized = json.dumps(manifests)
        self.assertNotIn("PRIVATE KEY", serialized)

    def test_rejects_overlapping_cidrs_default_route_and_bad_keys(self):
        local_pk = _fake_wg_key(1)
        peer_pk = _fake_wg_key(2)

        with self.assertRaises(cloud_vpn.CloudVpnError):
            cloud_vpn.render_site_to_site_vpn(
                org="acme",
                project="core-api",
                name="bad-overlap",
                project_cidr="10.80.0.0/20",
                remote_cidrs=["10.80.4.0/24"],
                peer_public_key=peer_pk,
                peer_endpoint="vpn.office.example:51820",
                local_public_key=local_pk,
            )

        with self.assertRaises(cloud_vpn.CloudVpnError):
            cloud_vpn.render_site_to_site_vpn(
                org="acme",
                project="core-api",
                name="bad-default",
                project_cidr="10.80.0.0/20",
                remote_cidrs=["0.0.0.0/0"],
                peer_public_key=peer_pk,
                peer_endpoint="vpn.office.example:51820",
                local_public_key=local_pk,
            )

        with self.assertRaises(cloud_vpn.CloudVpnError):
            cloud_vpn.render_site_to_site_vpn(
                org="acme",
                project="core-api",
                name="bad-key",
                project_cidr="10.80.0.0/20",
                remote_cidrs=["192.168.50.0/24"],
                peer_public_key="not-a-valid-key",
                peer_endpoint="vpn.office.example:51820",
                local_public_key=local_pk,
            )

        for bad_kw in (
            {"peer_endpoint": "127.0.0.1:51820"},
            {"peer_endpoint": "169.254.169.254:51820"},
            {"image": "ghcr.io/swirl-cloud/wireguard:latest"},
            {"secret_store_name": "../bad"},
            {"listen_port": True},
            {"remote_cidrs": "192.168.50.0/24"},
            {"remote_cidrs": ["0.0.0.0/1"]},
            {"remote_cidrs": ["0.0.0.0/0"], "allow_default_route": "false"},
        ):
            kw = {
                "org": "acme", "project": "core-api", "name": "bad-extra",
                "project_cidr": "10.80.0.0/20", "remote_cidrs": ["192.168.50.0/24"],
                "peer_public_key": peer_pk, "peer_endpoint": "vpn.office.example:51820",
                "local_public_key": local_pk,
            }
            kw.update(bad_kw)
            with self.assertRaises(cloud_vpn.CloudVpnError, msg=f"Should reject {bad_kw}"):
                cloud_vpn.render_site_to_site_vpn(**kw)

    def test_key_rotation_bumps_generation_and_updates_vault_path_and_annotation(self):
        old_pk = _fake_wg_key(31)
        new_pk = _fake_wg_key(32)
        peer_pk = _fake_wg_key(44)
        plan = cloud_vpn.plan_key_rotation(
            org="acme",
            project="core-api",
            name="lyon-dc",
            current_generation=1,
            previous_local_public_key=old_pk,
            new_local_public_key=new_pk,
            peer_public_key=peer_pk,
            peer_endpoint="lyon.example.net:51820",
            project_cidr="10.81.0.0/20",
            remote_cidrs=["172.24.0.0/16"],
        )
        self.assertEqual(plan["next_generation"], 2)
        self.assertNotEqual(plan["previous_fingerprint"], plan["new_fingerprint"])
        self.assertEqual(plan["vault_secret_path"], "cloud/acme/core-api/vpn/lyon-dc/v2")
        ext_secret = plan["manifests"][0]
        deploy = plan["manifests"][2]
        self.assertEqual(
            ext_secret["spec"]["data"][0]["remoteRef"]["key"],
            "cloud/acme/core-api/vpn/lyon-dc/v2",
        )
        self.assertEqual(
            deploy["spec"]["template"]["metadata"]["annotations"]["swirl.cloud/key-generation"],
            "v2",
        )

        with self.assertRaises(cloud_vpn.CloudVpnError):
            cloud_vpn.plan_key_rotation(
                org="acme",
                project="core-api",
                name="lyon-dc",
                current_generation=1,
                previous_local_public_key=old_pk,
                new_local_public_key=old_pk,
                peer_public_key=peer_pk,
                peer_endpoint="lyon.example.net:51820",
                project_cidr="10.81.0.0/20",
                remote_cidrs=["172.24.0.0/16"],
            )

    def test_no_manifest_compiler_emits_removed_eso_v1beta1(self):
        offenders = []
        for path in sorted((ROOT / "scripts").rglob("*.py")):
            text = path.read_text(encoding="utf-8", errors="replace")
            if '"apiVersion": "external-secrets.io/v1beta1"' in text or "'apiVersion': 'external-secrets.io/v1beta1'" in text:
                offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual([], offenders, f"Removed external-secrets.io/v1beta1 emitted by: {offenders}")


if __name__ == "__main__":
    unittest.main()
