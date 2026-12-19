#!/usr/bin/env python3
"""Tests for external Kubernetes target cluster preflight validator (TODO §52 / ADR 0066)."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import target_cluster_preflight as tcp  # noqa: E402


class TargetClusterPreflightTests(unittest.TestCase):
    def test_admits_capable_managed_eu_cluster_and_marks_host_controls_shared_responsibility(self):
        res = tcp.evaluate_external_target_cluster({
            "name": "scaleway-kapsule-prod",
            "provider": "scaleway-kapsule",
            "kubernetes_version": "v1.32.4",
            "cni": "cilium",
            "has_default_storage_class": True,
            "has_volume_snapshot_class": True,
            "has_ingress_or_gateway": True,
            "has_metrics_server": True,
        })
        self.assertTrue(res["admitted"], res["blockers"])
        self.assertFalse(res["statelessOnly"])
        self.assertIn("host-hardening", res["sharedResponsibilityHostControls"])
        self.assertIn("integrity-monitoring", res["sharedResponsibilityHostControls"])

    def test_refuses_old_k8s_or_non_enforcing_cni_and_supports_stateless_opt_in(self):
        bad = tcp.evaluate_external_target_cluster({
            "name": "legacy-flannel",
            "kubernetes_version": "v1.28.9",
            "cni": "flannel",
            "has_default_storage_class": False,
            "has_volume_snapshot_class": False,
            "has_ingress_or_gateway": False,
            "has_metrics_server": False,
        })
        self.assertFalse(bad["admitted"])
        self.assertGreaterEqual(len(bad["blockers"]), 4)

        stateless = tcp.evaluate_external_target_cluster(
            {
                "name": "stateless-edge",
                "kubernetes_version": "v1.31.2",
                "cni": "calico",
                "has_default_storage_class": False,
                "has_volume_snapshot_class": False,
                "has_ingress_or_gateway": True,
                "has_metrics_server": True,
            },
            allow_stateless_only=True,
        )
        self.assertTrue(stateless["admitted"])
        self.assertTrue(stateless["statelessOnly"])
        self.assertEqual(len(stateless["warnings"]), 1)

        # String "false" for boolean capability or malformed version must raise TargetClusterError
        with self.assertRaises(tcp.TargetClusterError):
            tcp.evaluate_external_target_cluster({
                "name": "bad-bool",
                "kubernetes_version": "v1.31.2",
                "cni": "cilium",
                "has_ingress_or_gateway": "false",
            })
        with self.assertRaises(tcp.TargetClusterError):
            tcp.parse_k8s_minor("v1.31;evil")


if __name__ == "__main__":
    unittest.main()
