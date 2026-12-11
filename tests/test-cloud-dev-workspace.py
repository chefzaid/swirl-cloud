#!/usr/bin/env python3
"""Tests for Cloud Development Environment golden-path compiler."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_dev_workspace as cde  # noqa: E402


class CloudDevWorkspaceTest(unittest.TestCase):
    def test_compiles_pss_restricted_idle_culled_dev_workspace(self):
        docs = cde.compile_dev_workspace(
            org="acme",
            project="storefront",
            developer="alice-dev",
            repo_url="https://gitlab.example.eu/acme/storefront.git",
            size="medium",
            idle_timeout_minutes=45,
            allowed_egress_cidrs=["198.51.100.0/24"],
        )
        self.assertEqual([d["kind"] for d in docs], ["ExternalSecret", "StatefulSet", "Service", "NetworkPolicy"])
        ext, sts, svc, netpol = docs
        self.assertEqual(sts["metadata"]["namespace"], "tenant-acme-storefront")
        self.assertEqual(sts["metadata"]["annotations"]["swirl-cloud.io/idle-timeout-minutes"], "45")
        pod_spec = sts["spec"]["template"]["spec"]
        self.assertFalse(pod_spec["automountServiceAccountToken"])
        self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])
        ctr = pod_spec["containers"][0]
        self.assertTrue(ctr["securityContext"]["readOnlyRootFilesystem"])
        self.assertFalse(ctr["securityContext"]["allowPrivilegeEscalation"])
        self.assertEqual(ctr["resources"]["limits"], {"cpu": "4", "memory": "8Gi"})
        self.assertEqual(ext["spec"]["dataFrom"][0]["extract"]["key"], "cloud/acme/storefront/workspaces/alice-dev")
        self.assertEqual(svc["spec"]["type"], "ClusterIP")
        self.assertEqual(len(netpol["spec"]["egress"]), 3)

    def test_rejects_unpinned_image_world_egress_and_bad_timeout(self):
        with self.assertRaises(cde.DevWorkspaceError):
            cde.compile_dev_workspace(
                org="acme", project="web", developer="bob",
                repo_url="https://gitlab.example.eu/acme/web.git",
                allowed_egress_cidrs=["0.0.0.0/0"],
            )
        with self.assertRaises(cde.DevWorkspaceError):
            cde.compile_dev_workspace(
                org="acme", project="web", developer="bob",
                repo_url="https://gitlab.example.eu/acme/web.git",
                image="ghcr.io/swirl-cloud/code-server:latest",
            )
        with self.assertRaises(cde.DevWorkspaceError):
            cde.compile_dev_workspace(
                org="acme", project="web", developer="bob",
                repo_url="https://gitlab.example.eu/acme/web.git",
                idle_timeout_minutes=1000,
            )


if __name__ == "__main__":
    unittest.main()
