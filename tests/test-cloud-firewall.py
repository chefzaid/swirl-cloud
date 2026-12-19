#!/usr/bin/env python3
"""Tests for stateful Cloud Firewall / Security Group compiler."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_firewall as fw  # noqa: E402


class CloudFirewallTest(unittest.TestCase):
    def test_default_deny_inbound_and_scoped_vm_or_tag_rules(self):
        default_sg = fw.compile_security_group(
            org="acme", project="web", name="strict-default",
            target_type="vm", target_value="vm_abc123",
        )
        self.assertEqual(default_sg["metadata"]["namespace"], "tenant-acme-web")
        self.assertEqual(default_sg["spec"]["policyTypes"], ["Ingress", "Egress"])
        self.assertEqual(default_sg["spec"]["ingress"], [])
        self.assertEqual(len(default_sg["spec"]["egress"]), 1)  # DNS only

        web_sg = fw.compile_security_group(
            org="acme", project="web", name="edge-https",
            target_type="tag", target_value={"tier": "frontend"},
            ingress_rules=[
                {"protocol": "TCP", "port": 443, "cidrs": ["0.0.0.0/0", "::/0"]},
                {"protocol": "TCP", "port": 22, "cidr": "198.51.100.0/24"},
            ],
            egress_rules=[
                {"protocol": "TCP", "port": 443, "cidr": "0.0.0.0/0"},
            ],
        )
        self.assertEqual(
            web_sg["spec"]["podSelector"]["matchLabels"],
            {"swirl-cloud.io/tag-tier": "frontend"},
        )
        self.assertEqual(len(web_sg["spec"]["ingress"]), 2)
        self.assertEqual(len(web_sg["spec"]["egress"]), 2)

    def test_blocks_world_open_ssh_or_db_and_outbound_smtp_port_25(self):
        with self.assertRaises(fw.CloudFirewallError):
            fw.compile_security_group(
                org="acme", project="web", name="bad-ssh",
                target_type="vm", target_value="vm_1",
                ingress_rules=[{"protocol": "TCP", "port": 22, "cidr": "0.0.0.0/0"}],
            )
        # Split-world /1 CIDR and boolean ports also refused
        with self.assertRaises(fw.CloudFirewallError):
            fw.compile_security_group(
                org="acme", project="web", name="bad-split-world",
                target_type="vm", target_value="vm_1",
                ingress_rules=[{"protocol": "TCP", "port": 22, "cidr": "128.0.0.0/1"}],
            )
        with self.assertRaises(fw.CloudFirewallError):
            fw.compile_security_group(
                org="acme", project="web", name="bad-bool-port",
                target_type="vm", target_value="vm_1",
                ingress_rules=[{"protocol": "TCP", "port": True, "cidr": "198.51.100.0/24"}],
            )

        with self.assertRaises(fw.CloudFirewallError):
            fw.compile_security_group(
                org="acme", project="web", name="bad-pg",
                target_type="network", target_value="net_1",
                ingress_rules=[{"protocol": "TCP", "port": 5400, "end_port": 5500, "cidr": "::/0"}],
            )

        with self.assertRaises(fw.CloudFirewallError):
            fw.compile_security_group(
                org="acme", project="web", name="bad-smtp",
                target_type="vm", target_value="vm_1",
                egress_rules=[{"protocol": "TCP", "port": 25, "cidr": "0.0.0.0/0"}],
            )
        # String "false" must NOT bypass allow_world_admin or allow_smtp_port_25 guards
        with self.assertRaises(fw.CloudFirewallError):
            fw.compile_security_group(
                org="acme", project="web", name="bad-str-smtp",
                target_type="vm", target_value="vm_1",
                egress_rules=[{"protocol": "TCP", "port": 25, "cidr": "0.0.0.0/0"}],
                allow_smtp_port_25="false",
            )
        with self.assertRaises(fw.CloudFirewallError):
            fw.compile_security_group(
                org="acme", project="web", name="bad-str-cidrs",
                target_type="vm", target_value="vm_1",
                ingress_rules=[{"protocol": "TCP", "port": 443, "cidrs": "0.0.0.0/0"}],
            )

        # Explicit justification permits bastion SSH override with audit annotation
        bastion = fw.compile_security_group(
            org="acme", project="web", name="jumpbox",
            target_type="vm", target_value="vm_jump",
            ingress_rules=[{"protocol": "TCP", "port": 22, "cidr": "0.0.0.0/0"}],
            allow_world_admin=True,
            justification="Temporary emergency bastion approved in ticket OPS-42",
        )
        self.assertIn("OPS-42", bastion["metadata"]["annotations"]["swirl-cloud.io/world-admin-justification"])

    def test_rejects_invalid_kubernetes_label_selectors(self):
        for bad_kwargs in (
            {"target_type": "vm", "target_value": "vm with spaces"},
            {"target_type": "network", "target_value": "../infra"},
            {"target_type": "tag", "target_value": {"bad/key": "ok"}},
            {"target_type": "tag", "target_value": {"tier": "bad value\n"}},
            {"target_type": "tag", "target_value": {"k" * 60: "ok"}},
        ):
            with self.assertRaises(fw.CloudFirewallError):
                fw.compile_security_group(org="acme", project="web", name="bad-sel", **bad_kwargs)


if __name__ == "__main__":
    unittest.main()
