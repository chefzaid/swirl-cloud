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
                self.assertTrue(pod_spec["securityContext"]["runAsNonRoot"])
                c = pod_spec["containers"][0]
                self.assertEqual(c["resources"]["limits"]["nvidia.com/gpu"], 1)
                self.assertFalse(c["securityContext"]["allowPrivilegeEscalation"])
                self.assertEqual(c["securityContext"]["capabilities"]["drop"], ["ALL"])

                # Wildcard egress 0.0.0.0/0 MUST be refused
                with self.assertRaisesRegex(aw.WorkspaceError, "0.0.0.0/0"):
                    aw.compile_notebook_workspace(
                        plane, org_id="acme", project_id="analytics", username="alice",
                        egress_allow_cidrs=["0.0.0.0/0"],
                    )

                # Project GPU quota = 0 refuses GPU workspace
                plane.set_quota("acme", "nogpu", {"gpus": 0}, actor="root", role="owner")
                with self.assertRaises(cp.QuotaExceededError):
                    aw.compile_notebook_workspace(
                        plane, org_id="acme", project_id="nogpu", username="bob", size="nb-gpu-l4"
                    )
            finally:
                plane.close()


if __name__ == "__main__":
    unittest.main()
