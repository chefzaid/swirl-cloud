#!/usr/bin/env python3
"""Tests for Kubernetes Gateway API & exposure-level compiler."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import gateway_api_compiler as gw  # noqa: E402


class GatewayApiCompilerTest(unittest.TestCase):
    def test_private_app_has_zero_public_dns_and_binds_vpn_gateway(self):
        priv = gw.compile_http_exposure(
            name="internal-bi",
            namespace="corp",
            hostname="bi.internal.example.eu",
            service_name="metabase",
            service_port=3000,
            exposure="private",
        )
        self.assertFalse(priv["create_public_dns"])
        self.assertEqual(priv["parent_gateway"], "swirl-vpn-gateway")
        self.assertEqual(priv["manifest"]["kind"], "HTTPRoute")
        self.assertEqual(priv["manifest"]["metadata"]["annotations"]["swirl-cloud.io/public-dns"], "false")

        staff = gw.compile_http_exposure(
            name="ops-portal",
            namespace="infra",
            hostname="ops.example.eu",
            service_name="portal",
            service_port=8080,
            exposure="staff-only",
            access_group="platform-admins",
        )
        self.assertTrue(staff["create_public_dns"])
        filters = staff["manifest"]["spec"]["rules"][0]["filters"]
        self.assertEqual(filters[1]["extensionRef"]["name"], "oauth2-proxy-platform-admins")

        with self.assertRaises(gw.GatewayApiError):
            gw.compile_http_exposure(
                name="bad-staff", namespace="infra", hostname="bad.example.eu",
                service_name="app", exposure="staff-only", access_group="",
            )
        for bad_prefix in ("no-leading-slash", "/api/../admin", "/api\n  evil: true"):
            with self.assertRaises(gw.GatewayApiError, msg=bad_prefix):
                gw.compile_http_exposure(
                    name="bad-path", namespace="apps", hostname="ok.example.eu",
                    service_name="app", path_prefix=bad_prefix,
                )

    def test_tcp_and_udp_l4_routes_validate_ports_and_source_cidrs(self):
        git_ssh = gw.compile_l4_route(
            name="gitlab-ssh",
            namespace="infra",
            protocol="TCP",
            external_port=2222,
            service_name="gitlab-shell",
            service_port=22,
            allowed_source_cidrs=["198.51.100.0/24"],
        )
        self.assertEqual(git_ssh["manifest"]["kind"], "TCPRoute")
        self.assertTrue(git_ssh["dns_proxy_bypass"])

        wg_udp = gw.compile_l4_route(
            name="staff-vpn",
            namespace="infra",
            protocol="UDP",
            external_port=51820,
            service_name="netbird-wireguard",
            service_port=51820,
        )
        self.assertEqual(wg_udp["manifest"]["kind"], "UDPRoute")

        with self.assertRaises(gw.GatewayApiError):
            gw.compile_l4_route(
                name="bad-http", namespace="infra", protocol="TCP",
                external_port=443, service_name="svc", service_port=443,
            )
        with self.assertRaises(gw.GatewayApiError):
            gw.compile_http_exposure(
                name="bad-gw", namespace="apps", hostname="ok.example.eu",
                service_name="app", gateway_namespace="../kube-system",
            )


if __name__ == "__main__":
    unittest.main()
