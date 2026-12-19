#!/usr/bin/env python3
"""Tests for JupyterHub data-work notebook workspaces, Vault mounts, egress lock, and idle culling (TODO §58)."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import ai_workspaces as aw  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402


class AiWorkspacesTests(unittest.TestCase):
    def test_gpu_workspace_hardening_vault_mounts_and_egress_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(
                str(pathlib.Path(tmp) / "ws.db"),
                driver=cozystack_driver.InMemoryCozystackDriver(),
            )
            try:
                out = aw.compile_notebook_workspace(
                    plane,
                    org_id="acme",
                    project_id="analytics",
                    username="alice",
                    size="nb-gpu-l4",
                    idle_cull_minutes=45,
                    egress_allow_cidrs=["198.51.100.0/24"],
                    mount_bucket="datasets",
                    mount_postgres="warehouse-db",
                )
                kinds = [m["kind"] for m in out["manifests"]]
                self.assertEqual(kinds, ["ExternalSecret", "NetworkPolicy", "StatefulSet"])

                sts = out["manifests"][2]
                pod_spec = sts["spec"]["template"]["spec"]
                self.assertFalse(pod_spec["automountServiceAccountToken"])
                self.assertIs(pod_spec["hostUsers"], False)
                self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])
                c = pod_spec["containers"][0]
                self.assertEqual(c["resources"]["limits"]["nvidia.com/gpu"], 1)
                self.assertFalse(c["securityContext"]["allowPrivilegeEscalation"])
                self.assertEqual(c["securityContext"]["capabilities"]["drop"], ["ALL"])

                # Wildcard egress 0.0.0.0/0, non-zero /0, invalid CIDR, and internal cluster CIDRs MUST be refused
                with self.assertRaisesRegex(aw.WorkspaceError, "0.0.0.0/0"):
                    aw.compile_notebook_workspace(
                        plane, org_id="acme", project_id="analytics", username="alice",
                        egress_allow_cidrs=["0.0.0.0/0"],
                    )
                for bad_cidr in ("1.2.3.4/0", "999.999.999.999/24", "169.254.169.254/32", "10.0.0.0/8", "127.0.0.1/32", "100.64.0.1/32", "fc00::/7", "::ffff:10.0.0.1/128"):
                    with self.assertRaises(aw.WorkspaceError, msg=f"Should reject CIDR {bad_cidr}"):
                        aw.compile_notebook_workspace(
                            plane, org_id="acme", project_id="analytics", username="alice",
                            egress_allow_cidrs=[bad_cidr],
                        )
                with self.assertRaises(aw.WorkspaceError):
                    aw.compile_notebook_workspace(
                        plane, org_id="acme", project_id="analytics", username="alice",
                        image="registry.eu.internal/nb@sha256:short",
                    )
                with self.assertRaises(aw.WorkspaceError):
                    aw.compile_notebook_workspace(
                        plane, org_id="acme", project_id="analytics", username="alice",
                        keycloak_issuer_url="http://insecure.example/realms/x",
                    )
                # Vault secret path traversal via mount_bucket / mount_postgres MUST be refused
                with self.assertRaises(aw.WorkspaceError):
                    aw.compile_notebook_workspace(
                        plane, org_id="acme", project_id="analytics", username="alice",
                        mount_bucket="../../../infra/vault-root",
                    )
                with self.assertRaises(aw.WorkspaceError):
                    aw.compile_notebook_workspace(
                        plane, org_id="acme", project_id="analytics", username="alice",
                        mount_postgres="../../other/proj/postgres/db",
                    )

                # Project GPU quota = 0 refuses GPU workspace
                plane.set_quota("acme", "nogpu", {"gpus": 0}, actor="root", role="owner")
                with self.assertRaises(cp.QuotaExceededError):
                    aw.compile_notebook_workspace(
                        plane, org_id="acme", project_id="nogpu", username="bob", size="nb-gpu-l4"
                    )

                # DNS egress must be strictly scoped to kube-system/kube-dns
                cpu_ws = aw.compile_notebook_workspace(plane, org_id="acme", project_id="analytics", username="alice")
                np = next(m for m in cpu_ws["manifests"] if m["kind"] == "NetworkPolicy")
                dns_to = np["spec"]["egress"][0]["to"][0]
                self.assertEqual(dns_to["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"], "kube-system")
                self.assertEqual(dns_to["podSelector"]["matchLabels"]["k8s-app"], "kube-dns")
            finally:
                plane.close()


if __name__ == "__main__":
    unittest.main()
